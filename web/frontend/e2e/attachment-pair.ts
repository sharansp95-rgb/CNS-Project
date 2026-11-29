import { expect, type Browser } from "@playwright/test";
export const runId = process.env.E2E_RUN_ID || Date.now().toString(36);
export const password = "Browser-test-password-42!";
export async function pair(browser: Browser, tag: string) {
  const prefix = `${browser.browserType().name()}_${runId}_${tag}_`;
  const [a, b] = await Promise.all([
    browser.newContext(),
    browser.newContext(),
  ]);
  const [pa, pb] = [await a.newPage(), await b.newPage()];
  for (const [page, me, peer] of [
    [pa, "alice", "bob"],
    [pb, "bob", "alice"],
  ] as const) {
    await page.goto("/");
    await page.getByLabel("Username", { exact: true }).fill(prefix + me);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByLabel("Peer username", { exact: true }).fill(prefix + peer);
    await page.getByRole("button", { name: "Create an identity" }).click();
  }
  await expect(pa.getByLabel("Message", { exact: true })).toBeEnabled();
  await expect(pb.getByLabel("Message", { exact: true })).toBeEnabled();
  return { pa, pb, close: () => Promise.all([a.close(), b.close()]) };
}
// Local signed URL, or a presigned URL straight to the bucket in production.
export const OBJECT_URL = /\/api\/attachments\/object\/|X-Amz-Signature=/;
