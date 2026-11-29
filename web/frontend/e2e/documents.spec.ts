import { test, expect, type Page, type Route } from "@playwright/test";
import { readFileSync } from "node:fs";
import documents from "../../../tests/fixtures/document_attachments.json" with { type: "json" };
import { pair, OBJECT_URL } from "./attachment-pair";

test.describe.configure({ mode: "serial" });
let pa: Page, pb: Page, closeAll: () => Promise<unknown>;
let received = 0;
const card = (page: Page) => page.getByTestId("attachment");

test.beforeAll(async ({ browser }) => {
  const peers = await pair(browser, "doc");
  ({ pa, pb } = peers);
  closeAll = peers.close;
});
test.afterAll(async () => closeAll?.());

const documentPayload = (file: (typeof documents)[number]) => ({
  name: file.name,
  mimeType: file.mime,
  buffer: Buffer.from(file.bytes, "base64"),
});

async function sendDocument(file: (typeof documents)[number]) {
  const index = received;
  await pa.getByLabel("Attach file").setInputFiles(documentPayload(file));
  await expect(card(pb)).toHaveCount(index + 1);
  received++;
  const item = card(pb).nth(index);
  await expect(item).toContainText(file.name);
  return item;
}

test("documents are sent encrypted and downloaded with no inline rendering", async () => {
  for (const file of documents.filter((value) => value.code === null)) {
    const put = pa.waitForRequest(
      (request) => request.method() === "PUT" && OBJECT_URL.test(request.url()),
    );
    const item = await sendDocument(file);
    const ciphertext = (await put).postDataBuffer();
    const original = documentPayload(file).buffer;
    expect(ciphertext).toHaveLength(original.length + 28);
    expect(ciphertext?.includes(original)).toBe(false);
    if (file.mime === "text/csv")
      await expect(item).toContainText(
        "Formulas in this CSV may run in a spreadsheet",
      );
    await item
      .getByRole("button", { name: "Verify document " + file.name })
      .click();
    await expect(item.locator("img, video, iframe, embed, object")).toHaveCount(
      0,
    );
    await expect(pb.getByRole("dialog", { name: "Image viewer" })).toHaveCount(
      0,
    );
    const download = pb.waitForEvent("download");
    await item.getByRole("button", { name: "Save", exact: true }).click();
    const saved = await download;
    expect(saved.suggestedFilename()).toBe(file.name);
    expect(readFileSync((await saved.path())!)).toEqual(original);
  }
});

test("documents with a modified or substituted storage response cannot be saved", async () => {
  const file = documents.find((value) => value.name === "report.pdf")!;
  const original = await sendDocument(file);
  const modified = await sendDocument(file);
  const substituted = await sendDocument(file);
  const responses: Buffer[] = [];
  const handle = async (route: Route) => {
    if (route.request().method() !== "GET") return route.continue();
    const response = await route.fetch();
    const bytes = Buffer.from(await response.body());
    responses.push(bytes);
    if (responses.length === 2) bytes[0] ^= 1;
    await route.fulfill({
      response,
      body: responses.length === 3 ? responses[0] : bytes,
    });
  };
  await pb.route(OBJECT_URL, handle);
  try {
    await original.getByRole("button", { name: /Verify document/ }).click();
    await expect(
      original.getByRole("button", { name: "Save", exact: true }),
    ).toBeVisible();
    for (const item of [modified, substituted]) {
      await item.getByRole("button", { name: /Verify document/ }).click();
      await expect(item.getByRole("alert")).toContainText(
        "ciphertext hash mismatch",
      );
      await expect(
        item.getByRole("button", { name: "Save", exact: true }),
      ).toHaveCount(0);
    }
  } finally {
    await pb.unroute(OBJECT_URL, handle);
  }
});

test("a PDF download can recover from a failed transfer and wait for a delayed response", async () => {
  // The substituted PDF from the prior test is still unopened and can be retried.
  const item = card(pb).last();
  await expect(item).toContainText("report.pdf");
  const verify = item.getByRole("button", { name: /Verify document/ });
  const save = item.getByRole("button", { name: "Save", exact: true });
  const fail = (route: Route) => route.abort("failed");
  await pb.route(OBJECT_URL, fail);
  try {
    await verify.click();
    await expect(item.getByRole("alert")).toHaveText(
      "⚠ Could not download the attachment: Network error talking to storage",
    );
    await expect(save).toHaveCount(0);
  } finally {
    await pb.unroute(OBJECT_URL, fail);
  }

  let release: () => void = () => {};
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  const delay = async (route: Route) => {
    await pending;
    await route.continue();
  };
  await pb.route(OBJECT_URL, delay);
  try {
    await verify.click();
    await expect(item.getByRole("progressbar")).toBeVisible();
    await expect(save).toHaveCount(0);
    release();
    await expect(save).toBeVisible();
    await expect(item.getByRole("alert")).toHaveCount(0);
  } finally {
    release();
    await pb.unroute(OBJECT_URL, delay);
  }
});

test("the picker rejects an executable signature labelled as a PDF", async () => {
  const wrong = documents.find(
    (value) => value.name === "mislabelled_document.pdf",
  )!;
  const before = received;
  await pa.getByLabel("Attach file").setInputFiles(documentPayload(wrong));
  await expect(pa.getByRole("alert")).toContainText(
    "Unsupported file type or invalid document",
  );
  await expect(card(pb)).toHaveCount(before);
});
