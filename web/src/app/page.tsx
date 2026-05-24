import { redirect } from "next/navigation";

/**
 * Root is always a redirect into the app shell. Unauthed users get
 * bounced from the (app) layout to /login; authed users land on the
 * dashboard.
 */
export default function HomePage(): never {
  redirect("/dashboard");
}
