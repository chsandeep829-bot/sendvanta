import { handleStorage } from "./storage.js";
import { handleDatabase } from "./database.js";
export async function platformServices(request, env, user, url) {
  if (url.pathname.startsWith("/api/platform/storage")) return handleStorage(request, env, user, url);
  if (url.pathname.startsWith("/api/platform/database")) return handleDatabase(request, env, user, url);
  return null;
}
