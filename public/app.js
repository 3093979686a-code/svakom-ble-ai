const $ = (selector) => document.querySelector(selector);
let csrfToken = "";
let controlEnabled = false;

function message(node, text, error = false) {
  node.textContent = text;
  node.classList.toggle("error", error);
}
async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
  const response = await fetch(path, { ...options, headers, credentials: "same-origin", cache: "no-store" });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `请求失败（${response.status}）`);
  return data;
}
function updateMode() {
  const speedMode = $("#mode").value === "speed";
  $("#speed-controls").hidden = !speedMode;
  $("#pattern-controls").hidden = speedMode;
}
function updateLabels() {
  $("#speed-value").textContent = `${Math.round(Number($("#speed").value) * 100)}%`;
  $("#level-value").textContent = `${Math.round(Number($("#level").value) * 100)}%`;
}
function renderLock() {
  $("#send-button").disabled = !controlEnabled;
  $("#stop-button").disabled = !controlEnabled;
  $("#lock-banner").textContent = controlEnabled
    ? "服务器控制开关已开启。每次点击只提交一条有时限的指令。"
    : "控制功能当前处于锁定状态。此页面不会向设备发送控制指令。";
  $("#lock-banner").classList.toggle("active", controlEnabled);
}
async function refreshStatus() {
  const status = await api("/panel/api/status", { method: "GET" });
  controlEnabled = status.controlEnabled === true;
  renderLock();
}
$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message($("#login-message"), "正在登录……");
  try {
    const result = await api("/panel/api/login", {
      method: "POST",
      body: JSON.stringify({ password: $("#password").value })
    });
    csrfToken = result.csrfToken;
    $("#password").value = "";
    $("#login-card").hidden = true;
    $("#panel-card").hidden = false;
    await refreshStatus();
    message($("#panel-message"), "登录成功。");
  } catch (error) {
    message($("#login-message"), error.message, true);
  }
});
$("#mode").addEventListener("change", updateMode);
$("#speed").addEventListener("input", updateLabels);
$("#level").addEventListener("input", updateLabels);

$("#send-button").addEventListener("click", async () => {
  if (!controlEnabled) return;
  const command = $("#mode").value === "speed"
    ? { speed: Number($("#speed").value), sec: Number($("#duration").value) }
    : { pattern: Number($("#pattern").value), level: Number($("#level").value), sec: Number($("#duration").value) };
  $("#send-button").disabled = true;
  message($("#panel-message"), "正在提交……");
  try {
    const result = await api("/panel/api/command", { method: "POST", body: JSON.stringify(command) });
    message($("#panel-message"), result.accepted ? "指令已进入云端队列。" : "服务器未接受指令。");
  } catch (error) {
    message($("#panel-message"), error.message, true);
  } finally {
    $("#send-button").disabled = !controlEnabled;
  }
});
$("#stop-button").addEventListener("click", async () => {
  if (!controlEnabled) return;
  $("#stop-button").disabled = true;
  message($("#panel-message"), "正在提交停止指令……");
  try {
    const result = await api("/panel/api/command", { method: "POST", body: JSON.stringify({ stop: true }) });
    message($("#panel-message"), result.accepted ? "停止指令已进入队列。停止帧尚未独立验证。" : "服务器未接受停止指令。");
  } catch (error) {
    message($("#panel-message"), error.message, true);
  } finally {
    $("#stop-button").disabled = !controlEnabled;
  }
});
$("#logout-button").addEventListener("click", async () => {
  try { await api("/panel/api/logout", { method: "POST", body: "{}" }); } catch (_) {}
  csrfToken = "";
  controlEnabled = false;
  $("#panel-card").hidden = true;
  $("#login-card").hidden = false;
  message($("#login-message"), "已退出登录。");
});
updateMode();
updateLabels();
