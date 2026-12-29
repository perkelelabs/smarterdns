import template from "./template.mobileconfig";
import { respond } from "./profile.js";

export default {
  fetch: (request) => respond(request.method, new URL(request.url).pathname, template),
};
