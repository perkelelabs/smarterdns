// Fills the access label from the URL into the profile. The label is the only
// secret of the profile: it is never stored or checked here, so a wrong label
// gives a profile that the DNS servers refuse.
export const PLACEHOLDER = "access-label";

export function respond(method, path, template) {
  const label = /^\/([a-z0-9]{32})(?:\.mobileconfig)?$/.exec(path)?.[1];
  if (!label) return new Response("Not found\n", { status: 404 });
  if (method !== "GET" && method !== "HEAD") {
    return new Response("Method not allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
  }
  return new Response(method === "HEAD" ? null : template.replaceAll(PLACEHOLDER, label), {
    headers: {
      // Safari offers to install a profile only with this type.
      "content-type": "application/x-apple-aspen-config",
      "content-disposition": 'attachment; filename="smarterdns.mobileconfig"',
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      "x-robots-tag": "noindex",
    },
  });
}
