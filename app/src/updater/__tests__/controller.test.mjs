import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createUpdaterController,
  formatBytes,
  formatUpdaterError,
  validateManifestSecurity,
} from "../controller.ts";

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createFakeUpdate(overrides = {}) {
  let downloadCalls = 0;
  let closeCalls = 0;
  const handle = {
    currentVersion: "0.1.0",
    version: "0.2.0",
    date: "2026-12-21T12:00:00Z",
    body: "- 新增桌面端检查更新\n- 修复若干稳定性问题",
    rawJson: {
      version: "0.2.0",
      platforms: {
        "darwin-aarch64": {
          url: "https://github.com/tokgolich/OpsKeel/releases/download/v0.2.0/OpsKeel.app.tar.gz",
          signature: "dGVzdC1zaWduYXR1cmU=",
        },
      },
    },
    async downloadAndInstall(onEvent) {
      downloadCalls += 1;
      if (overrides.onDownload) {
        return overrides.onDownload(onEvent);
      }
      onEvent?.({ event: "Started", data: { contentLength: 1000 } });
      onEvent?.({ event: "Progress", data: { chunkLength: 250 } });
      onEvent?.({ event: "Progress", data: { chunkLength: 750 } });
      onEvent?.({ event: "Finished" });
    },
    async close() {
      closeCalls += 1;
    },
    ...overrides,
  };
  return {
    handle,
    get downloadCalls() {
      return downloadCalls;
    },
    get closeCalls() {
      return closeCalls;
    },
  };
}

describe("Updater state machine (AC-1 ~ AC-4)", () => {
  it("AC-1: 发现高版本后仅进入 available 展示信息，绝不自动下载或安装", async () => {
    const fake = createFakeUpdate();
    let relaunchCalls = 0;
    const controller = createUpdaterController({
      adapter: {
        isDesktopRuntime: () => true,
        check: async () => fake.handle,
        relaunch: async () => {
          relaunchCalls += 1;
        },
      },
    });

    await controller.checkSilent();

    assert.equal(controller.state.kind, "available");
    assert.equal(controller.state.version, "0.2.0");
    assert.equal(controller.state.currentVersion, "0.1.0");
    assert.equal(controller.state.body, fake.handle.body);
    assert.equal(fake.downloadCalls, 0, "未获人工确认前绝不能触发下载");
    assert.equal(relaunchCalls, 0, "未获人工确认前绝不能触发重启");
  });

  it("AC-2: 用户确认下载展示完整进度，并在允许重启时调用 relaunch", async () => {
    const fake = createFakeUpdate();
    let relaunchCalls = 0;
    const observed = [];

    const controller = createUpdaterController({
      adapter: {
        isDesktopRuntime: () => true,
        check: async () => fake.handle,
        relaunch: async () => {
          relaunchCalls += 1;
        },
      },
    });
    controller.subscribe((s) => observed.push(s));

    await controller.checkNow();
    await controller.downloadAndInstall();

    assert.equal(fake.downloadCalls, 1);
    assert.equal(relaunchCalls, 1);

    const downloadingStates = observed.filter((s) => s.kind === "downloading");
    assert.deepEqual(
      downloadingStates.map((s) => s.percent),
      [undefined, 0, 25, 100, 100],
    );
    assert.equal(controller.state.kind, "ready-to-restart");
    assert.equal(controller.state.restartBlocked, false);
  });

  it("AC-2: canRestart 返回 false 时停在 ready-to-restart，直到条件放行再重启", async () => {
    const fake = createFakeUpdate();
    let allowRestart = false;
    let relaunchCalls = 0;

    const controller = createUpdaterController({
      canRestart: () => allowRestart,
      adapter: {
        isDesktopRuntime: () => true,
        check: async () => fake.handle,
        relaunch: async () => {
          relaunchCalls += 1;
        },
      },
    });

    await controller.checkNow();
    await controller.downloadAndInstall();

    assert.equal(controller.state.kind, "ready-to-restart");
    assert.equal(controller.state.restartBlocked, true);
    assert.equal(relaunchCalls, 0, "活跃操作拦截期间不得自动重启");

    // 拦截仍生效时手动点重启依然拒绝
    await controller.restartNow();
    assert.equal(relaunchCalls, 0);
    assert.equal(controller.state.kind, "ready-to-restart");
    assert.equal(controller.state.restartBlocked, true);

    // 解除拦截后手动重启成功
    allowRestart = true;
    await controller.restartNow();
    assert.equal(relaunchCalls, 1);
    assert.equal(controller.state.restartBlocked, false);
  });

  it("AC-2: 点击「稍后提醒」关闭提示、释放资源，并在本次会话静默忽略同版本但允许手动重检", async () => {
    const fake1 = createFakeUpdate();
    const fake2 = createFakeUpdate();
    const fake3 = createFakeUpdate();
    const queue = [fake1.handle, fake2.handle, fake3.handle];

    const controller = createUpdaterController({
      adapter: {
        isDesktopRuntime: () => true,
        check: async () => queue.shift() ?? null,
        relaunch: async () => {},
      },
    });

    await controller.checkSilent();
    assert.equal(controller.state.kind, "available");

    await controller.dismissForSession();
    assert.equal(controller.state.kind, "idle");
    assert.equal(fake1.closeCalls, 1, "稍后提醒应释放 Rust 端 Update 资源");

    // 同一会话内再次静默检查同一版本不重复打扰
    await controller.checkSilent();
    assert.equal(controller.state.kind, "idle");
    assert.equal(fake2.closeCalls, 1);

    // 用户主动手动检查时恢复展示
    await controller.checkNow();
    assert.equal(controller.state.kind, "available");
    assert.equal(controller.state.version, "0.2.0");
  });

  it("AC-3: 纯浏览器预览态安全降级为 unsupported 且不调用 Tauri 插件", async () => {
    let checkCalls = 0;
    const controller = createUpdaterController({
      adapter: {
        isDesktopRuntime: () => false,
        check: async () => {
          checkCalls += 1;
          return null;
        },
        relaunch: async () => {},
      },
    });

    assert.equal(controller.state.kind, "unsupported");
    await controller.checkSilent();
    await controller.checkNow();
    await controller.downloadAndInstall();
    assert.equal(checkCalls, 0);
    assert.equal(controller.state.kind, "unsupported");
  });

  it("AC-3: 无新版本时静默回 idle、手动进入 up-to-date；离线/异常时静默不弹窗、手动明确报错", async () => {
    const fixedDate = new Date("2026-12-21T14:30:00Z");
    let mode = "none";

    const controller = createUpdaterController({
      adapter: {
        isDesktopRuntime: () => true,
        now: () => fixedDate,
        check: async () => {
          if (mode === "none") return null;
          if (mode === "timeout") throw new Error("request timed out");
          throw new Error("expected value at line 1 column 1 (invalid json)");
        },
        relaunch: async () => {},
      },
    });

    await controller.checkSilent();
    assert.equal(controller.state.kind, "idle");

    await controller.checkNow();
    assert.equal(controller.state.kind, "up-to-date");
    assert.equal(controller.state.checkedAt, fixedDate.toISOString());

    // 启动静默检查遇到网络超时：静默回到 idle，绝不弹出错误条
    mode = "timeout";
    await controller.checkSilent();
    assert.equal(controller.state.kind, "idle");

    // 手动检查遇到网络超时：明确错误提示且可重试
    await controller.checkNow();
    assert.equal(controller.state.kind, "error");
    assert.equal(controller.state.retryable, true);

    // 手动检查遇到非法 JSON：明确错误提示且软件不崩溃
    mode = "invalid-json";
    await controller.checkNow();
    assert.equal(controller.state.kind, "error");
    assert.equal(controller.state.retryable, true);
    assert.match(controller.state.message, /更新清单格式异常/);
  });

  it("AC-4: 清单含明文 HTTP 下载链接或缺失签名时直接硬拒绝，不触发下载", async () => {
    const httpUpdate = createFakeUpdate({
      rawJson: {
        version: "0.2.0",
        platforms: {
          "darwin-aarch64": {
            url: "http://insecure.example.com/OpsKeel.tar.gz",
            signature: "dGVzdC1zaWduYXR1cmU=",
          },
        },
      },
    });
    const controller = createUpdaterController({
      adapter: {
        isDesktopRuntime: () => true,
        check: async () => httpUpdate.handle,
        relaunch: async () => {},
      },
    });

    await controller.checkNow();
    assert.equal(controller.state.kind, "error");
    assert.equal(controller.state.retryable, false);
    assert.match(controller.state.message, /HTTPS/);
    assert.equal(httpUpdate.closeCalls, 1);

    await controller.downloadAndInstall();
    assert.equal(httpUpdate.downloadCalls, 0);

    // 缺失签名或缺少下载源字段同样硬拒绝
    assert.equal(
      validateManifestSecurity({
        url: "https://github.com/tokgolich/OpsKeel/releases/download/v0.2.0/pkg.tar.gz",
        signature: "   ",
      }).ok,
      false,
    );
    assert.equal(validateManifestSecurity({ version: "0.2.0" }).ok, false);
  });

  it("AC-4: 下载阶段签名校验/篡改失败时硬拒绝并回到安全 error 状态、不调用 relaunch", async () => {
    let relaunchCalls = 0;
    const tampered = createFakeUpdate({
      onDownload: async () => {
        throw new Error("minisign signature verification failed");
      },
    });

    const controller = createUpdaterController({
      adapter: {
        isDesktopRuntime: () => true,
        check: async () => tampered.handle,
        relaunch: async () => {
          relaunchCalls += 1;
        },
      },
    });

    await controller.checkNow();
    await controller.downloadAndInstall();

    assert.equal(relaunchCalls, 0);
    assert.equal(controller.state.kind, "error");
    assert.equal(controller.state.retryable, false);
    assert.match(controller.state.message, /签名校验未通过/);
  });

  it("防并发重入：checking 与 downloading 期间重复触发被安全忽略", async () => {
    const checkGate = createDeferred();
    const downloadGate = createDeferred();
    let checkCount = 0;

    const fake = createFakeUpdate({
      onDownload: async (onEvent) => {
        onEvent?.({ event: "Started", data: { contentLength: undefined } });
        onEvent?.({ event: "Progress", data: { chunkLength: 512 } });
        await downloadGate.promise;
        onEvent?.({ event: "Finished" });
      },
    });

    const controller = createUpdaterController({
      adapter: {
        isDesktopRuntime: () => true,
        check: async () => {
          checkCount += 1;
          return checkGate.promise;
        },
        relaunch: async () => {},
      },
    });

    // 并发触发两次 checkNow，实际仅发一次请求
    const p1 = controller.checkNow();
    const p2 = controller.checkNow();
    assert.equal(controller.state.kind, "checking");
    assert.equal(checkCount, 1);
    checkGate.resolve(fake.handle);
    await Promise.all([p1, p2]);
    assert.equal(controller.state.kind, "available");

    // 并发触发两次 downloadAndInstall，且下载中触发 checkNow 也被忽略
    const d1 = controller.downloadAndInstall();
    const d2 = controller.downloadAndInstall();
    await controller.checkNow();
    assert.equal(fake.downloadCalls, 1);
    assert.equal(checkCount, 1);
    assert.equal(controller.state.kind, "downloading");
    assert.equal(controller.state.percent, undefined);
    assert.equal(controller.state.downloaded, 512);

    downloadGate.resolve();
    await Promise.all([d1, d2]);
    assert.equal(controller.state.kind, "ready-to-restart");
  });

  it("辅助函数：formatBytes 与 Linux .deb 降级提示格式正确", () => {
    assert.equal(formatBytes(0), "0 B");
    assert.equal(formatBytes(512), "512 B");
    assert.equal(formatBytes(1536), "1.5 KB");
    assert.equal(formatBytes(5 * 1024 * 1024), "5.0 MB");

    const debErr = formatUpdaterError(new Error("Failed to install .deb package"));
    assert.equal(debErr.retryable, false);
    assert.equal(debErr.manualDownloadRecommended, true);
    assert.match(debErr.message, /GitHub Releases/);
  });
});
