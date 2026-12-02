/**
 * IOC values are never rendered as links. They are shown defanged so a stray click or a copy into a browser
 * cannot reach attacker infrastructure. Copy buttons copy the original value for tooling.
 */
export function defang(value: string, type: string): string {
  const t = type.toLowerCase();
  if (/^(md5|sha1|sha256|sha512|ssdeep|tlsh|hash|file_hash|imphash|ja3|ja3s|jarm)/.test(t)) return value;
  let out = value;
  out = out.replace(/^([a-z][a-z0-9+.-]*):\/\//i, (_m, scheme: string) => `${scheme.replace(/t/gi, "x")}[://]`);
  if (t === "ipv6") out = out.replace(/:/g, "[:]");
  else if (t === "email" || t === "email-addr") out = out.replace(/@/g, "[@]");
  // Dots in the authority part (and in the path's file extensions) are bracketed.
  out = out.replace(/\./g, "[.]");
  return out;
}
