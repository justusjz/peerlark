// The join page (/join): hands the invite in the link's fragment to the
// app, as weft://enroll?... (which older versions know, too), and shows it
// for `peerlark enroll`. The
// fragment never reaches the server; it's dropped from the address bar
// (and so the history) once read.
(function () {
  "use strict";
  var fields = new URLSearchParams(location.hash.slice(1));
  // each field once: another reader could take another one
  function field(name) {
    var values = fields.getAll(name);
    return values.length === 1 ? values[0] : null;
  }
  var server = field("server");
  var ca = field("ca");
  // an invite for everyone (who signs in) has no code; one that's there
  // isn't empty
  var code = fields.has("code") ? field("code") || null : "";
  var origin = null;
  try {
    origin = new URL(server).origin;
  } catch (e) {}
  // only invites to this server: a link here mustn't lead elsewhere
  if (!server || origin !== location.origin || !ca || code === null) {
    document.getElementById("invite-box").hidden = true;
    document.getElementById("bad").hidden = false;
    return;
  }
  // from what was checked, not the link's own text: the app may read that
  // differently
  var invite =
    "weft://enroll?server=" +
    encodeURIComponent(server) +
    "&ca=" +
    encodeURIComponent(ca);
  if (code) {
    invite += "&code=" + encodeURIComponent(code);
  }
  if (field("machine") === "1") {
    invite += "&machine=1";
  }
  history.replaceState(null, "", location.pathname);
  document.getElementById("server").textContent = server;
  document.getElementById("open").href = invite;
  document.getElementById("invite").value = invite;
  // phones only: a desktop browser would only say it has no app for it
  if (/Android/i.test(navigator.userAgent)) {
    location.href = invite;
  }
})();
