export default {
  fetch(request, env) {
    const url = new URL(request.url);
    if (url.hostname === "www.dcg-tool.com") {
      url.hostname = "dcg-tool.com";
      return Response.redirect(url.href, 308);
    }
    return env.ASSETS.fetch(request);
  },
};
