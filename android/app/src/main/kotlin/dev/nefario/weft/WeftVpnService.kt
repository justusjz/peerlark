package dev.nefario.weft

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.system.OsConstants
import android.util.Log
import java.net.InetAddress
import java.util.concurrent.Executor
import kotlin.concurrent.thread

/**
 * The VPN: runs a Weft node on the TUN device the system gives us. Runs in a
 * process of its own (see the manifest), so that a crash in it (Weft aborts
 * on bugs) doesn't take the app down. The node is in the networks of all
 * profiles that are on (see [Profiles.on]). The system starts the service for
 * always-on VPN, too.
 *
 * It also owns every enrollment thread (see [Weft.event]): a running
 * node's, and, while the VPN is off, one alone, to wait for a new
 * certificate before connecting, or to sign in again. Never two for the
 * same device at once, as both would renew: whatever comes next only starts
 * once everything before it has ended.
 */
class WeftVpnService : VpnService() {
    private data class Running(
        val handle: Long,
        /** All profiles' IDs, in order, with their names. */
        val profiles: Map<String, String>,
        /** The networks', to show. */
        val name: String,
        val iface: Interface,
        /** When the enrolled ones' certificates expire, by ID. */
        val notAfter: MutableMap<String, Long>,
        /** What their networks offer that the user hasn't decided on: told once about new ones. */
        val undecided: MutableMap<String, Set<String>>,
        /** The networks behind the phone that it serves, as a gateway. */
        var served: List<String>,
    )

    /** The running node. Main thread only, like everything here. */
    private var running: Running? = null

    /**
     * The enrollment thread of enrolled [profiles] alone, while the VPN is
     * off: waiting for a valid certificate to [connect] with, or signing in
     * again.
     */
    private class Alone(val handle: Long, val profiles: List<String>, val name: String, var connect: Boolean)

    private var alone: Alone? = null

    /** Nodes and event loops that haven't ended yet. */
    private var ending = 0

    /** What to do once everything has ended (connect again); nothing: stop. */
    private var next: (() -> Unit)? = null

    /** The state to show once everything has ended, without [next]. */
    private var finalState: State = State.Stopped

    /** Tells the running node about network changes. */
    private var watcher: NetworkWatcher? = null

    /**
     * Keep the phone and its Wi-Fi awake while it's a gateway: others wait
     * for it, also with the screen off. From Android 14, the system decides
     * itself about the Wi-Fi's power saving then, which costs some latency.
     */
    private val awake by lazy {
        getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "peerlark:gateway")
            .apply { setReferenceCounted(false) }
    }

    @Suppress("DEPRECATION")
    private val wifiAwake by lazy {
        applicationContext.getSystemService(WifiManager::class.java)
            .createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "peerlark:gateway")
            .apply { setReferenceCounted(false) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> disconnect()
            ACTION_REAUTH -> reauth(intent.getStringExtra(EXTRA_PROFILE) ?: "")
            ACTION_REAUTH_CANCEL -> handleFor(intent.getStringExtra(EXTRA_PROFILE) ?: "")?.let { endAlone(it) }
            ACTION_REAUTH_CODE ->
                reauthCode(intent.getStringExtra(EXTRA_PROFILE) ?: "", intent.getStringExtra(EXTRA_CODE) ?: "")
            ACTION_DNS_STATUS -> dnsStatus(intent.getStringExtra(EXTRA_PROFILE) ?: "")
            ACTION_REFRESH -> refresh(intent.getStringExtra(EXTRA_PROFILE) ?: "")
            // ours, or the system's for always-on VPN (SERVICE_INTERFACE)
            else -> connect()
        }
        return START_NOT_STICKY
    }

    private fun idle() = running == null && alone == null && ending == 0

    /** Connects to the networks of the profiles that are on, or again, if they or their settings changed. */
    private fun connect() {
        val profiles = Profiles(this)
        val ids = profiles.on()
        val name = nameOf(profiles, ids)
        // right away: Android ends a service started in the foreground
        // that doesn't say so within seconds, also one about to fail
        startForeground(getString(R.string.connected_to, name))
        if (ids.isEmpty()) {
            if (idle()) {
                fail("", getString(R.string.no_profile))
            } else {
                disconnect()
            }
            return
        }
        alone?.takeIf { it.profiles == ids }?.let {
            // signing in, or waiting: connects once the certificate is valid
            it.connect = true
            State.write(this, State.Waiting(name))
            return
        }
        if (!idle()) {
            next = { connect() }
            stopAll()
            return
        }
        start(profiles, ids, name)
    }

    /** The names of the profiles [ids], to show. */
    private fun nameOf(profiles: Profiles, ids: List<String>): String {
        val names = profiles.list().associate { it.id to it.name }
        return ids.mapNotNull { names[it] }.joinToString(", ")
    }

    /** Connects to the networks of the profiles [ids]; nothing else runs. */
    private fun start(profiles: Profiles, ids: List<String>, allNames: String) {
        var name = allNames
        try {
            val members = profiles.members(ids)
            val summaries = members.mapNotNull { m -> m.state?.let { m.id to Weft.summary(it) } }.toMap()
            if (members.all { summaries[it.id]?.removed == true }) {
                fail(name, getString(R.string.removed))
                return
            }
            if (members.none { summaries[it.id]?.valid != false }) {
                waitForCertificate(members.filter { summaries[it.id]?.removed != true }, connect = true)
                return
            }
            // those the node can't be in now are left out (the app says why)
            val overview = Weft.offers(members)
            val used = members.filter { overview[it.id]?.leftOut == null }
            if (used.isEmpty()) {
                fail(name, overview.values.firstNotNullOfOrNull { it.leftOut }.orEmpty())
                return
            }
            name = used.joinToString(", ") { it.name }
            val iface = Weft.inspect(members)
            State.write(this, State.Connecting(name))
            // before establishing: then, our network is still the underlying one
            val connectivity = getSystemService(ConnectivityManager::class.java)
            val network = connectivity.activeNetwork
            val properties = connectivity.getLinkProperties(network)
            val dns = dnsServers(properties)
            val builder = Builder()
                .setSession(name)
                .setMtu(iface.mtu)
                .setMetered(false)
                .setConfigureIntent(openApp())
                // Weft's own UDP sockets must not go through the VPN
                .addDisallowedApplication(packageName)
            for (address in iface.addresses) {
                val (ip, len) = prefix(address)
                builder.addAddress(ip, len)
            }
            for (route in iface.routes) {
                val (ip, len) = prefix(route)
                builder.addRoute(ip, len)
            }
            // Weft's own resolver: every app's DNS goes to it, through the VPN
            for (server in iface.dns) {
                val ip = InetAddress.getByName(server)
                builder.addDnsServer(ip).addRoute(ip, if (server.contains(':')) 128 else 32)
            }
            // a family without an address, route or DNS server of ours would
            // be blocked altogether (e.g. all IPv4 with an IPv6-only
            // overlay): let it go to the underlying network instead. Only
            // the routes above go through the VPN either way
            builder.allowFamily(OsConstants.AF_INET).allowFamily(OsConstants.AF_INET6)
            val tun = builder.establish() ?: throw IllegalStateException("the VPN isn't allowed (anymore)")
            val handle = Weft.start(members, tun.detachFd(), dns)
            val names = members.associate { it.id to it.name }
            running = Running(
                handle, names, name, iface,
                summaries.mapValues { it.value.notAfter }.toMutableMap(),
                summaries.keys.associateWith { profiles.undecided(it) }.toMutableMap(),
                served(members),
            )
            stayAwake()
            ending += 1
            if (summaries.isNotEmpty()) {
                ending += 1
                EventLoop(this, names, handle, onState = { id, state -> newState(handle, id, state) }, onEnd = { ended() })
            }
            watcher?.close()
            watcher = NetworkWatcher(connectivity, handle, Seen.of(network, properties))
            State.write(this, State.Running(name))
            showConnected(name)
            val shown = name
            if (iface.dns.isNotEmpty()) {
                thread(name = "weft-dns") { askUpstream(handle) }
            }
            thread(name = "weft-await") {
                val reason = Weft.await(handle)
                // back on the main thread, where `running` lives
                mainExecutor.execute { stopped(handle, shown, reason) }
            }
        } catch (e: Exception) {
            Log.e(TAG, "can't connect", e)
            fail(name, e.message ?: e.toString())
        }
    }

    /**
     * Runs the enrollment thread alone, for enrolled profiles whose
     * certificates expired (it renews them, or the user signs in again), or
     * to sign in again while the VPN is off. [connect]: once one is valid.
     */
    private fun waitForCertificate(members: List<Member>, connect: Boolean): Long {
        val handle = Weft.startEnrollment(members)
        val name = members.joinToString(", ") { it.name }
        val waiting = Alone(handle, members.map { it.id }, name, connect)
        alone = waiting
        ending += 1
        val names = members.associate { it.id to it.name }
        EventLoop(this, names, handle, onState = { _, state -> stateAlone(waiting, state) }, onEnd = {
            if (alone === waiting) alone = null
            ended()
        })
        if (connect) {
            State.write(this, State.Waiting(name))
            startForeground(getString(R.string.waiting_for, name))
        } else {
            startForeground(getString(R.string.signing_in, name))
        }
        return handle
    }

    /**
     * Asks the underlying network's resolvers what the apps ask Weft's
     * resolver, until the node stops. Our own process is excluded from the
     * VPN, so its default network (null) is the underlying one, with its
     * Private DNS. The answers come on the main thread.
     */
    private fun askUpstream(handle: Long) {
        val resolver = DnsResolver.getInstance()
        val inline = Executor { it.run() }
        while (true) {
            val query = Weft.dnsQuery(handle) ?: return
            resolver.rawQuery(null, query.msg, DnsResolver.FLAG_EMPTY, inline, null,
                object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) =
                        Weft.dnsAnswer(handle, query.id, answer)

                    override fun onError(error: DnsResolver.DnsException) =
                        Weft.dnsAnswer(handle, query.id, null)
                })
        }
    }

    /** A new state from the enrollment thread alone. */
    private fun stateAlone(waiting: Alone, state: String) {
        val summary = Weft.summary(state)
        if (summary.removed) {
            // from the last one: the thread ends by itself
            finalState = State.Failed(waiting.name, getString(R.string.removed))
        } else if (summary.valid && waiting.connect) {
            next = { connect() }
            Weft.stopEnrollment(waiting.handle)
        }
    }

    /**
     * A new state of the profile [id] from the running node's enrollment
     * thread (the node took it already, if it could).
     */
    private fun newState(handle: Long, id: String, state: String) {
        val current = running?.takeIf { it.handle == handle } ?: return
        val profiles = Profiles(this)
        val summary = Weft.summary(state)
        if (summary.removed) {
            val others = current.profiles.keys - id
            if (others.all { other -> profiles.state(other)?.let { Weft.summary(it).removed } == true }) {
                // the node stops by itself
                finalState = State.Failed(current.name, getString(R.string.removed))
                return
            }
        } else {
            if (summary.notAfter != current.notAfter[id]) {
                // a new certificate: signed in again, if that was needed
                current.notAfter[id] = summary.notAfter
                profiles.setReauth(id, false)
                Notifications.signedIn(this)
            }
            val undecided = profiles.undecided(id)
            if (!current.undecided[id].orEmpty().containsAll(undecided)) {
                Notifications.offers(this, current.profiles[id].orEmpty())
            }
            current.undecided[id] = undecided
        }
        val members = profiles.members(current.profiles.keys.toList())
        val served = served(members)
        if (served != current.served) {
            // a machine's, from its server
            Log.i(TAG, "a gateway to: $served")
            current.served = served
            stayAwake()
            showConnected(current.name)
        }
        val iface = runCatching { Weft.inspect(members) }.getOrNull()
        if (iface != current.iface) {
            Log.i(TAG, "the VPN needs a new TUN device: connecting again")
            next = { connect() }
            stopAll()
        }
    }

    /** The networks a node with [members] serves; none if they don't go together (now). */
    private fun served(members: List<Member>): List<String> =
        runCatching { Weft.served(members).toList() }.getOrDefault(emptyList())

    /** Holds the locks while the running node is a gateway, and only then. */
    @SuppressLint("WakelockTimeout") // as long as the user has the VPN on
    private fun stayAwake() {
        if (running?.served.orEmpty().isNotEmpty()) {
            awake.acquire()
            wifiAwake.acquire()
        } else {
            if (awake.isHeld) awake.release()
            if (wifiAwake.isHeld) wifiAwake.release()
        }
    }

    /** Signs in again (asked by the app): through the running node, or the enrollment thread alone. */
    private fun reauth(id: String) {
        val profiles = Profiles(this)
        val name = profiles.list().find { it.id == id }?.name ?: ""
        // started in the foreground for this, too
        running?.let { showConnected(it.name) }
            ?: startForeground(getString(R.string.signing_in, name))
        val handle = handleFor(id) ?: if (idle()) {
            try {
                waitForCertificate(enrolled(profiles, id), connect = false)
            } catch (e: Exception) {
                answer(id, error = e.message ?: e.toString())
                stopIfIdle()
                return
            }
        } else {
            answer(id, error = getString(R.string.busy))
            return
        }
        thread(name = "weft-reauth") {
            val (url, error) = try {
                Weft.reauth(handle, id) to null
            } catch (e: Exception) {
                null to (e.message ?: e.toString())
            }
            mainExecutor.execute {
                answer(id, url = url, error = error)
                if (error != null) endAlone(handle)
            }
        }
    }

    private fun reauthCode(id: String, code: String) {
        val handle = handleFor(id) ?: run {
            answer(id, error = getString(R.string.reauth_gone))
            return
        }
        thread(name = "weft-reauth") {
            val progress = Weft.reauthCode(handle, id, code)
            mainExecutor.execute {
                if (progress.error == null) {
                    Profiles(this).setReauth(id, false)
                    Notifications.signedIn(this)
                    endAlone(handle)
                } else if (!progress.again) {
                    endAlone(handle)
                }
                answer(id, error = progress.error, again = progress.again, done = progress.error == null)
            }
        }
    }

    /** When the user last had each profile ask its server ([SystemClock.elapsedRealtime]). */
    private val refreshedAt = mutableMapOf<String, Long>()

    /**
     * Asks the enrolled profile [id]'s server for a new configuration now
     * (asked by the app): through the running node, or the enrollment
     * thread alone, started for this. At most once a minute per profile,
     * also across threads alone. Answers with [ACTION_REFRESH_ANSWER].
     */
    private fun refresh(id: String) {
        val profiles = Profiles(this)
        val name = profiles.list().find { it.id == id }?.name ?: ""
        // started in the foreground for this, too
        running?.let { showConnected(it.name) }
            ?: startForeground(getString(R.string.refreshing, name))
        val last = refreshedAt[id]
        if (last != null && SystemClock.elapsedRealtime() - last < 60_000) {
            refreshAnswer(id, result = "too_soon")
            stopIfIdle()
            return
        }
        val existing = handleFor(id)
        val handle = existing ?: if (idle()) {
            try {
                waitForCertificate(enrolled(profiles, id), connect = false).also {
                    startForeground(getString(R.string.refreshing, name))
                }
            } catch (e: Exception) {
                refreshAnswer(id, error = e.message ?: e.toString())
                stopIfIdle()
                return
            }
        } else {
            refreshAnswer(id, error = getString(R.string.busy))
            return
        }
        refreshedAt[id] = SystemClock.elapsedRealtime()
        thread(name = "weft-refresh") {
            val (result, error) = try {
                Weft.refresh(handle, id) to null
            } catch (e: Exception) {
                null to (e.message ?: e.toString())
            }
            mainExecutor.execute {
                refreshAnswer(id, result = result, error = error)
                // only the thread started for this (not one signing in)
                if (existing == null) endAlone(handle)
            }
        }
    }

    private fun refreshAnswer(id: String, result: String? = null, error: String? = null) {
        sendBroadcast(
            Intent(ACTION_REFRESH_ANSWER).setPackage(packageName)
                .putExtra(EXTRA_PROFILE, id)
                .putExtra(EXTRA_RESULT, result)
                .putExtra(EXTRA_ERROR, error),
        )
    }

    /** The enrolled profile [id], for an enrollment thread alone. */
    private fun enrolled(profiles: Profiles, id: String): List<Member> =
        profiles.members(listOf(id)).filter { it.state != null }
            .ifEmpty { throw IllegalStateException(getString(R.string.not_enrolled)) }

    /** The enrollment thread for profile [id] (the running node's, or alone). */
    private fun handleFor(id: String): Long? =
        running?.takeIf { id in it.notAfter }?.handle ?: alone?.takeIf { id in it.profiles }?.handle

    /** Ends the enrollment thread alone with [handle], unless it waits to connect. */
    private fun endAlone(handle: Long) {
        alone?.takeIf { it.handle == handle && !it.connect }?.let { Weft.stopEnrollment(it.handle) }
    }

    /** Answers the app with the resolver's status, if [id] runs (see [ACTION_DNS_STATUS_ANSWER]). */
    private fun dnsStatus(id: String) {
        val handle = running?.takeIf { id in it.profiles }?.handle
        if (handle == null) {
            // started for this alone
            if (idle()) stopSelf()
            return
        }
        // it waits for the resolver's thread
        thread(name = "dns-status") {
            sendBroadcast(
                Intent(ACTION_DNS_STATUS_ANSWER).setPackage(packageName)
                    .putExtra(EXTRA_PROFILE, id)
                    .putExtra(EXTRA_JSON, Weft.dnsStatus(handle)),
            )
        }
    }

    /** Tells the app how signing in again goes (see [ACTION_REAUTH_ANSWER]). */
    private fun answer(id: String, url: String? = null, error: String? = null, again: Boolean = false, done: Boolean = false) {
        sendBroadcast(
            Intent(ACTION_REAUTH_ANSWER).setPackage(packageName)
                .putExtra(EXTRA_PROFILE, id)
                .putExtra(EXTRA_URL, url)
                .putExtra(EXTRA_ERROR, error)
                .putExtra(EXTRA_AGAIN, again)
                .putExtra(EXTRA_DONE, done),
        )
    }

    private fun stopAll() {
        running?.let { Weft.stop(it.handle) }
        alone?.let { Weft.stopEnrollment(it.handle) }
    }

    private fun disconnect() {
        next = null
        finalState = State.Stopped
        if (idle()) stopIfIdle() else stopAll()
    }

    /** The node with [handle] has stopped, by [disconnect] if [reason] is null. */
    private fun stopped(handle: Long, name: String, reason: String?) {
        if (running?.handle == handle) {
            running = null
            stayAwake()
            watcher?.close()
            watcher = null
        }
        if (reason != null && next == null) finalState = State.Failed(name, reason)
        ended()
    }

    /** A node or event loop has ended. */
    private fun ended() {
        ending -= 1
        stopIfIdle()
    }

    /** Once everything has ended: what's next, or stop. */
    private fun stopIfIdle() {
        if (!idle()) return
        val action = next
        next = null
        if (action != null) {
            action()
            return
        }
        State.write(this, finalState)
        finalState = State.Stopped
        stopService()
    }

    private fun fail(name: String, reason: String) {
        finalState = State.Failed(name, reason)
        stopIfIdle()
    }

    private fun stopService() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Another VPN took over, or the user revoked ours. */
    override fun onRevoke() {
        disconnect()
    }

    override fun onDestroy() {
        watcher?.close()
        stopAll()
        running = null
        stayAwake()
        super.onDestroy()
    }

    /** What the node was last told about the network it runs over. */
    private data class Seen(val network: Network?, val addresses: Set<InetAddress>, val dns: List<String>) {
        companion object {
            fun of(network: Network?, properties: LinkProperties?) = Seen(
                network,
                properties?.linkAddresses.orEmpty().map { it.address }.toSet(),
                dnsServers(properties).toList(),
            )
        }
    }

    /**
     * Tells the node with [handle] when the network under it changes: another
     * network (Wi-Fi, mobile data), or new addresses or DNS servers on the
     * same one. Everything happens on the main thread.
     */
    private class NetworkWatcher(
        private val connectivity: ConnectivityManager,
        private val handle: Long,
        private var seen: Seen,
    ) {
        /** Networks other than VPNs, and what we know of them. */
        private val physical = mutableMapOf<Network, Pair<NetworkCapabilities?, LinkProperties?>>()

        /** The best of them, as Android says (from Android 12). */
        private var best: Network? = null

        private val handler = Handler(Looper.getMainLooper())

        /** What the node was last told about local networks: prefixes with their networks. */
        private var locals: List<Pair<String, Long>>? = null

        /** A second after the last news: networks come and go in steps. */
        private val check = Runnable { check() }

        private val physicalCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) =
                update { physical[network] = capabilities to physical[network]?.second }

            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) =
                update { physical[network] = physical[network]?.first to properties }

            override fun onLost(network: Network) = update { physical.remove(network) }
        }

        // not the default network: for our app, that's our VPN, even though
        // the app is excluded from it
        private val bestCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = update { best = network }

            override fun onLost(network: Network) = update { if (best == network) best = null }
        }

        init {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            connectivity.registerNetworkCallback(request, physicalCallback, handler)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                connectivity.registerBestMatchingNetworkCallback(request, bestCallback, handler)
            }
        }

        private fun update(change: () -> Unit) {
            change()
            handler.removeCallbacks(check)
            handler.postDelayed(check, 1000)
        }

        private fun check() {
            val locals = locals()
            if (locals != this.locals) {
                this.locals = locals
                Weft.gatewayNetworks(
                    handle, locals.map { it.first }.toTypedArray(), locals.map { it.second }.toLongArray(),
                )
            }
            val network = current()
            val now = Seen.of(network, network?.let { physical[it]?.second })
            if (now == seen) return
            Log.i(TAG, "the network changed: ${seen.network} -> ${now.network}")
            seen = now
            Weft.networkChanged(handle, now.dns.toTypedArray())
        }

        /** What's in Wi-Fi and Ethernet networks, or has a route there of its own. */
        private fun locals(): List<Pair<String, Long>> =
            physical.filterValues { it.first?.let(::isLocal) == true }.flatMap { (network, known) ->
                known.second?.routes.orEmpty().filter { !it.isDefaultRoute }
                    .map { "${it.destination.address.hostAddress}/${it.destination.prefixLength}" to network.networkHandle }
            }

        private fun isLocal(capabilities: NetworkCapabilities) =
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)

        /** The network our packets leave through. */
        private fun current(): Network? {
            best?.takeIf { physical[it]?.second != null }?.let { return it }
            // before Android 12: what Android prefers, usually
            fun validated(network: Network) =
                physical[network]?.first?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            fun local(network: Network) = physical[network]?.first?.let(::isLocal) == true
            // only those we know enough of
            val networks = physical.filterValues { it.second != null }.keys
            return networks.firstOrNull { validated(it) && local(it) }
                ?: networks.firstOrNull { validated(it) }
                ?: networks.firstOrNull()
        }

        fun close() {
            handler.removeCallbacks(check)
            connectivity.unregisterNetworkCallback(physicalCallback)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                connectivity.unregisterNetworkCallback(bestCallback)
            }
        }
    }

    /** Connected to the networks [name], and what the phone is a gateway to. */
    private fun showConnected(name: String) = startForeground(
        getString(R.string.connected_to, name),
        running?.served?.takeIf { it.isNotEmpty() }?.let { getString(R.string.gateway_to, it.joinToString(", ")) },
    )

    private fun startForeground(title: String, text: String? = null) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.channel_vpn), NotificationManager.IMPORTANCE_LOW),
        )
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openApp())
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION, notification)
        }
    }

    private fun openApp(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    companion object {
        private const val TAG = "weft"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        const val ACTION_CONNECT = "dev.nefario.weft.CONNECT"
        const val ACTION_DISCONNECT = "dev.nefario.weft.DISCONNECT"
        const val ACTION_REAUTH = "dev.nefario.weft.REAUTH"
        const val ACTION_REAUTH_CODE = "dev.nefario.weft.REAUTH_CODE"
        const val ACTION_REAUTH_CANCEL = "dev.nefario.weft.REAUTH_CANCEL"
        /**
         * How signing in again goes, for the app only: [EXTRA_URL] to sign
         * in at, or [EXTRA_ERROR] ([EXTRA_AGAIN]: another code may be
         * tried), or [EXTRA_DONE].
         */
        const val ACTION_REAUTH_ANSWER = "dev.nefario.weft.REAUTH_ANSWER"
        /** Asks for the resolver's status, answered with [ACTION_DNS_STATUS_ANSWER] if the profile runs. */
        const val ACTION_DNS_STATUS = "dev.nefario.weft.DNS_STATUS"
        /** The resolver's status, for the app only: [EXTRA_JSON], null without a resolver. */
        const val ACTION_DNS_STATUS_ANSWER = "dev.nefario.weft.DNS_STATUS_ANSWER"
        /** Asks an enrolled profile's server for a new configuration now; answered with [ACTION_REFRESH_ANSWER]. */
        const val ACTION_REFRESH = "dev.nefario.weft.REFRESH"
        /**
         * What asking came to, for the app only: [EXTRA_RESULT] ("updated",
         * "unchanged" or "too_soon"), or [EXTRA_ERROR].
         */
        const val ACTION_REFRESH_ANSWER = "dev.nefario.weft.REFRESH_ANSWER"
        const val EXTRA_RESULT = "result"
        const val EXTRA_JSON = "json"
        const val EXTRA_PROFILE = "profile"
        const val EXTRA_CODE = "code"
        const val EXTRA_URL = "url"
        const val EXTRA_ERROR = "error"
        const val EXTRA_AGAIN = "again"
        const val EXTRA_DONE = "done"

        /** Connects with the profiles that are on (see [Profiles.on]), also again after changes. */
        fun connect(context: Context) {
            context.startForegroundService(Intent(context, WeftVpnService::class.java).setAction(ACTION_CONNECT))
        }

        /** Starts signing in again to the enrolled profile [profile]; answers with [ACTION_REAUTH_ANSWER]. */
        fun reauth(context: Context, profile: String) {
            context.startForegroundService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_REAUTH).putExtra(EXTRA_PROFILE, profile),
            )
        }

        fun reauthCode(context: Context, profile: String, code: String) {
            context.startService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_REAUTH_CODE)
                    .putExtra(EXTRA_PROFILE, profile).putExtra(EXTRA_CODE, code),
            )
        }

        /** The user gave up signing in again. */
        fun reauthCancel(context: Context, profile: String) {
            context.startService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_REAUTH_CANCEL).putExtra(EXTRA_PROFILE, profile),
            )
        }

        /** Asks the enrolled profile [profile]'s server for a new configuration now. */
        fun refresh(context: Context, profile: String) {
            context.startForegroundService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_REFRESH).putExtra(EXTRA_PROFILE, profile),
            )
        }

        fun dnsStatus(context: Context, profile: String) {
            context.startService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_DNS_STATUS).putExtra(EXTRA_PROFILE, profile),
            )
        }

        fun disconnect(context: Context) {
            context.startService(Intent(context, WeftVpnService::class.java).setAction(ACTION_DISCONNECT))
        }

        private fun dnsServers(properties: LinkProperties?): Array<String> =
            properties?.dnsServers.orEmpty().mapNotNull { it.hostAddress }.toTypedArray()

        /** "fd00::2/64" */
        private fun prefix(text: String): Pair<InetAddress, Int> {
            val (ip, len) = text.split('/', limit = 2)
            return InetAddress.getByName(ip) to len.toInt()
        }
    }
}
