// In front of the static assets: one address for the site, always over HTTPS. Everything else is a file in out/.
// Only the site's own hosts are redirected, so `wrangler dev` on http://localhost keeps serving locally.
export default {
  fetch(request, env) {
    const url = new URL(request.url);
    const ours = url.hostname === "dcg-tool.com" || url.hostname === "www.dcg-tool.com";
    if (ours && (url.hostname !== "dcg-tool.com" || url.protocol === "http:")) {
      url.hostname = "dcg-tool.com";
      url.protocol = "https:";
      return Response.redirect(url.href, 308);
    }
    return env.ASSETS.fetch(request);
  },
};
