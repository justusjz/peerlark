package dev.nefario.weft;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class Test {
    static void check(boolean ok, String what) {
        if (!ok) {
            throw new AssertionError(what);
        }
        System.out.println("ok: " + what);
    }

    /** A profile for a node with no others, as the bridge takes it. */
    static String[] alone(String profile, String state, String routes) {
        return new String[] {"one", "One", profile, state, routes};
    }

    /** Several profiles for one node. */
    static String[] all(String[]... members) {
        return Arrays.stream(members).flatMap(Arrays::stream).toArray(String[]::new);
    }

    public static void main(String[] args) throws Exception {
        System.loadLibrary("weft_android");
        String profile = Files.readString(Path.of(args[0]));

        Interface i = Weft.inspect(alone(profile, null, null));
        check(i.name.equals("phone"), "name " + i.name);
        check(Arrays.equals(i.addresses, new String[] {"fd00::2/64"}), "addresses " + Arrays.toString(i.addresses));
        check(Arrays.equals(i.routes, new String[] {"fd00::/64", "192.168.1.0/24"}), "routes " + Arrays.toString(i.routes));
        check(i.mtu == 1280, "mtu " + i.mtu);
        check(i.dns.length == 0, "dns " + Arrays.toString(i.dns));

        check(Weft.served(alone(profile, null, null)).length == 0, "no gateway");
        String gateway = "gateway_proxy = true\n" + profile
            + "[[inbound]]\nproto = \"any\"\nlocal_cidrs = [\"192.168.7.0/24\"]\n";
        String[] served = Weft.served(alone(gateway, null, null));
        check(Arrays.equals(served, new String[] {"192.168.7.0/24"}), "a gateway to " + Arrays.toString(served));

        try {
            Weft.inspect(alone("this is not TOML", null, null));
            check(false, "a broken profile is rejected");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("line 1"), "a broken profile is rejected: " + e.getMessage());
        }
        try {
            Weft.start(alone(profile, null, null), -1, new String[] {"192.0.2.53"});
            check(false, "no TUN device is rejected");
        } catch (java.io.IOException e) {
            check(true, "no TUN device is rejected: " + e.getMessage());
        }
        Weft.networkChanged(42, new String[] {"192.0.2.53"});
        Weft.gatewayNetworks(42, new String[] {"192.168.1.0/24"}, new long[] {1});
        Weft.stop(42);
        Weft.dnsAnswer(42, 0, new byte[] {1, 2});
        Weft.dnsAnswer(42, 0, null);
        check(Weft.dnsQuery(42) == null, "no resolver, no queries");
        check(Weft.await(42) == null, "unknown handles do nothing");
        check(Weft.event(42) == null, "unknown enrollment threads have no events");
        Weft.stored(42, null);
        Weft.cancel(42);

        if (args.length > 2) {
            enroll(args[1]);
            renew(args[2]);
        }
        if (args.length > 3) {
            machine(args[3]);
        }
        if (args.length > 5) {
            several(args[4], Files.readString(Path.of(args[5])));
        }
    }

    // One node in the network of an enrolled profile and of one by hand.
    static void several(String invite, String profile) throws Exception {
        String[] home = {"h", "home", Weft.defaultProfile(), Weft.enroll(invite, "tv", false).state, null};
        String[] work = {"w", "work", profile, null, null};
        Interface i = Weft.inspect(all(home, work));
        check(i.addresses.length == 3 && i.addresses[2].equals("fd0b::2/64"), "both networks' addresses " + Arrays.toString(i.addresses));
        check(Weft.offers(all(home, work)).startsWith("[{\"id\":\"h\",\"routes\""), "in both networks");
        // the same network by hand: the enrolled one goes
        String[] same = {"s", "same", profile, null, null};
        try {
            Weft.inspect(all(work, same));
            check(false, "two with the same addresses are rejected");
        } catch (IllegalArgumentException e) {
            check(true, "two with the same addresses are rejected: " + e.getMessage());
        }
        String[] twice = home.clone();
        twice[0] = "t";
        String offers = Weft.offers(all(home, twice));
        check(offers.contains("\"id\":\"t\",\"left_out\":"), "left out: " + offers);
        check(Weft.inspect(all(home, twice)).addresses.length == 2, "the first one stays");
        try {
            Weft.inspect(new String[] {"h", "home"});
            check(false, "incomplete profiles are rejected");
        } catch (IllegalArgumentException e) {
            // expected
        }
        String routes = Weft.takeZone(null, "internal");
        check(routes.contains("preferred_zones = [\"internal\"]"), "takes the zone " + routes.trim());
        check(!Weft.yieldZone(routes, "internal").contains("preferred_zones"), "and yields it");

        long handle = Weft.startEnrollment(all(home, work));
        try {
            Weft.refresh(handle, "w");
            check(false, "a profile by hand has no server");
        } catch (java.io.IOException e) {
            check(true, "a profile by hand has no server: " + e.getMessage());
        }
        check(Weft.refresh(handle, "h").equals("unchanged"), "asks the enrolled one's server");
        Weft.stopEnrollment(handle);
        check(Weft.event(handle) == null, "stopped, too");
    }

    // Enrolling as a machine: only if the user agreed to it.
    static void machine(String invite) throws Exception {
        check(Weft.readInvite(invite).machine, "a machine's invite");
        try {
            Weft.enroll(invite, "kiosk", false);
            check(false, "a machine has to be confirmed");
        } catch (java.io.IOException e) {
            check(true, "a machine has to be confirmed: " + e.getMessage());
        }
        String state = Weft.enroll(invite, "kiosk", true).state;
        check(Weft.summary(state).machine, "enrolled as a machine");
        String decisions = Weft.machineDecisions();
        check(decisions.contains("machine = true"), "decisions " + decisions.trim());
        check(Weft.inspect(alone(Weft.defaultProfile(), state, decisions)).name.equals("kiosk"), "with its decisions");
    }

    // Enrolling with a code at the reference server, then the enrollment thread.
    static void enroll(String invite) throws Exception {
        try {
            Weft.readInvite("https://example.com");
            check(false, "a broken invite is rejected");
        } catch (IllegalArgumentException e) {
            check(true, "a broken invite is rejected: " + e.getMessage());
        }
        InviteInfo info = Weft.readInvite(invite);
        check(info.server.startsWith("http://127.0.0.1:") && info.ca != null && info.code && !info.machine, "invite " + info.server);

        check(Weft.readInvite(invite.replace("weft://", "peerlark://")).server.equals(info.server), "an invite with peerlark://");

        Progress p = Weft.enroll(invite, "phone", false);
        check(p.state != null && p.url == null && p.error == null, "enrolled with the code");
        Summary s = Weft.summary(p.state);
        check(s.name.equals("phone") && s.valid && !s.removed, "summary " + s.name + " " + Arrays.toString(s.addresses));
        check(s.network.equals("test CA"), "the network's name: " + s.network);
        check(s.groups.length == 1 && s.groups[0].equals("staff"), "groups " + Arrays.toString(s.groups));

        String profile = Weft.defaultProfile();
        Interface i = Weft.inspect(alone(profile, p.state, null));
        check(i.name.equals("phone") && i.addresses.length == 2, "an enrolled profile " + Arrays.toString(i.addresses));
        try {
            Weft.inspect(alone(profile, null, null));
            check(false, "an enrolled profile needs its state");
        } catch (IllegalArgumentException e) {
            check(true, "an enrolled profile needs its state: " + e.getMessage());
        }

        try {
            Weft.enroll(invite, "phone", false);
            check(false, "the code is used up");
        } catch (java.io.IOException e) {
            check(true, "the code is used up: " + e.getMessage());
        }

        long handle = Weft.startEnrollment(alone(profile, p.state, null));
        try {
            Weft.reauth(handle, "one");
            check(false, "a device enrolled with a code can't sign in again");
        } catch (java.io.IOException e) {
            check(true, "a device enrolled with a code can't sign in again: " + e.getMessage());
        }
        Progress r = Weft.reauthCode(handle, "one", "ACDEFH");
        check(r.error != null && !r.again, "no code without signing in: " + r.error);
        Weft.stopEnrollment(handle);
        check(Weft.event(handle) == null, "the stopped thread ends");
        check(Weft.event(handle) == null, "and its handle is gone");
    }

    // The enrollment thread renews: the app gets the state with the new
    // key, then the one with the new certificate, and stores each.
    static void renew(String invite) throws Exception {
        String state = Weft.enroll(invite, "tablet", false).state;
        long notAfter = Weft.summary(state).notAfter;
        long handle = Weft.startEnrollment(alone(Weft.defaultProfile(), state, null));
        int stores = 0;
        long deadline = System.currentTimeMillis() + 240_000;
        while (Weft.summary(state).notAfter == notAfter) {
            check(System.currentTimeMillis() < deadline, "renewed in time");
            Event e = Weft.event(handle);
            check(e != null && e.kind == 1 && e.profile.equals("one"), "a state to store");
            state = e.state;
            stores++;
            Weft.stored(handle, null);
        }
        check(stores == 2, "renewed: the new key, then the certificate (" + stores + " states)");
        Interface i = Weft.inspect(alone(Weft.defaultProfile(), state, null));
        check(i.name.equals("tablet"), "the renewed state works");
        // the server runs no lighthouse here, so it offers nothing; the
        // decisions still go through
        check(Weft.offers(alone(Weft.defaultProfile(), state, null)).equals("[{\"id\":\"one\",\"routes\":[],\"zones\":[],\"segments\":[]}]"), "nothing offered");
        String routes = Weft.decide(null, new String[] {"192.168.7.0/24", "internal"}, true);
        routes = Weft.decide(routes, new String[] {"10.1.0.0/16"}, false);
        for (String name : new String[] {"192.168.7.0/24", "10.1.0.0/16", "internal"}) {
            check(routes.contains("\"" + name + "\""), "decisions " + routes);
        }
        check(Weft.inspect(alone(Weft.defaultProfile(), state, routes)).name.equals("tablet"), "with decisions");
        try {
            Weft.decide(null, new String[] {"no name"}, true);
            check(false, "neither a prefix nor a zone: refused");
        } catch (IllegalArgumentException e) {
            // expected
        }
        String open = Weft.addInboundRule(Weft.defaultProfile(), "tcp", "53317", null);
        open = Weft.addInboundRule(open, "udp", null, "friends, family");
        check(Weft.inboundRules(open).equals("[{\"proto\":\"tcp\",\"port\":\"53317\"},"
            + "{\"proto\":\"udp\",\"groups\":[\"friends\",\"family\"]}]"), "rules " + Weft.inboundRules(open));
        check(Weft.inspect(alone(open, state, null)).name.equals("tablet"), "with rules");
        String closed = Weft.removeInboundRule(Weft.removeInboundRule(open, 0), 0);
        check(Weft.inboundRules(closed).equals("[]"), "rules removed");
        for (int index : new int[] {0, -1}) {
            try {
                Weft.removeInboundRule(closed, index);
                check(false, "no such rule: refused");
            } catch (IllegalArgumentException e) {
                // expected
            }
        }
        Weft.stopEnrollment(handle);
        check(Weft.event(handle) == null, "stopped");
    }
}
