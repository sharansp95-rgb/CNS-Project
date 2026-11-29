import { defineConfig } from "@playwright/test";
const browsers = ["chromium", "firefox", "webkit"] as const;
const external = process.env.BASE_URL;
export default defineConfig({
  testDir: "e2e",
  timeout: external ? 120000 : 45000,
  workers: 1,
  expect: { timeout: external ? 30000 : 10000 },
  use: { headless: true, trace: external ? "off" : "retain-on-failure" },
  projects: browsers.map((browserName, index) => ({
    name: browserName,
    workers: 1,
    use: {
      browserName,
      // Fake microphone for local call tests. WebKit is checked at runtime.
      ...(browserName === "chromium"
        ? {
            launchOptions: {
              args: [
                "--use-fake-device-for-media-stream",
                "--use-fake-ui-for-media-stream",
                "--disable-features=WebRtcHideLocalIpsWithMdns",
              ],
            },
            permissions: ["microphone"],
          }
        : browserName === "firefox"
          ? {
              launchOptions: {
                firefoxUserPrefs: {
                  "media.navigator.streams.fake": true,
                  "media.navigator.permission.disabled": true,
                },
              },
            }
          : {}),
      baseURL: external || `http://127.0.0.1:${8765 + index * 2}`,
    },
  })),
  webServer: external
    ? undefined
    : browsers.map((_, index) => ({
        command: "../../.venv/bin/python tests/run_server.py",
        env: { CNS_TEST_PORT: String(8765 + index * 2) },
        url: `http://127.0.0.1:${8765 + index * 2}`,
        reuseExistingServer: false,
        timeout: 30000,
      })),
});
