import { parseProfile } from "./parse-profile.js";

export function profileFromQuery(query) {
  return parseProfile(query.profile);
}
