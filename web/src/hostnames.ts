// The devices' names in DNS: a device called Laptop is laptop.<zone>.

// The zone to suggest for a network: "Example Inc." is example-inc.internal.
// With the network's name in it, a device in several networks can use the
// names of all of them. Names without any usable letter get plain internal.
export const suggestedZone = (network: string) => {
  const label = network
    .toLowerCase()
    .replace(/[äöüß]/g, (c) => ({ ä: "ae", ö: "oe", ü: "ue", ß: "ss" })[c]!)
    // é is e and an accent, which goes
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .slice(0, 63)
    .replace(/^-+|-+$/g, "");
  return label ? `${label}.internal` : "internal";
};

// Whether a device's name can be a hostname (as valid_hostname in cert.rs,
// but for the case).
export const isHostname = (name: string) =>
  /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name.toLowerCase());
