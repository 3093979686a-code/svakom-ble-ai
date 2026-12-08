"""
SVAKOM BLE bridge

默认安全模式：
  - 只扫描并连接 BLE，不读取云端命令、不向设备写入控制数据。
  - 只有明确设置 BLE_CONTROL_ENABLED=1 才会启动命令轮询与 BLE 写入。

PowerShell 示例：
  $env:BRIDGE_URL="https://你的 Railway 域名"
  $env:BRIDGE_SECRET="电脑端专用随机密钥"
  $env:BLE_CONTROL_ENABLED="0"
  py bridge.py

启用控制前，必须先完成服务端部署、密钥配置和协议确认。
"""

import asyncio
import json
import os
import time
import urllib.error
import urllib.request
from bleak import BleakScanner, BleakClient

WRITE_UUID = "0000ffe1-0000-1000-8000-00805f9b34fb"
NOTIFY_UUID = "0000ffe2-0000-1000-8000-00805f9b34fb"

HEADER = 0x55
POLL_SEC = 0.5
KEEPALIVE_SEC = 1.5
MAX_LOCAL_DURATION_SEC = 15.0
DEVICE_NAME_PART = "SL278"

BRIDGE_URL = os.environ.get("BRIDGE_URL", "").rstrip("/")
BRIDGE_SECRET = os.environ.get("BRIDGE_SECRET", "")
CONTROL_ENABLED = os.environ.get("BLE_CONTROL_ENABLED", "0") == "1"

current_cmd = None
current_until = 0.0
client_ref = None
write_lock = asyncio.Lock()


def log(message):
    print(message, flush=True)


def cmd_scale(speed):
    value = max(0, min(255, round(float(speed) * 255)))
    return bytes([HEADER, 4, 0, 0, 1, value, 0xAA])


def cmd_scale_stop():
    # 保留已提供协议中的停止帧；尚未独立验证它能否停止所有模式。
    return bytes([HEADER, 4, 0, 0, 0, 0, 0xAA])


def cmd_vibrate(pattern, level):
    mode = max(1, min(8, int(pattern)))
    intensity = max(1, min(5, round(float(level) * 5)))
    return bytes([HEADER, 3, 0, 0, mode, intensity, 0])


async def write_bytes(data):
    global client_ref
    if not CONTROL_ENABLED:
        log("安全锁已关闭控制写入；未向设备发送数据。")
        return False

    async with write_lock:
        client = client_ref
        if client is None or not client.is_connected:
            log("设备未连接，跳过写入。")
            return False
        try:
            await client.write_gatt_char(WRITE_UUID, data, response=False)
            return True
        except Exception as exc:
            log(f"BLE 写入失败：{exc}")
            return False


def parse_command(command):
    """本地二次校验；返回 (frame, duration_seconds)，无效命令返回 None。"""
    if not isinstance(command, dict):
        return None

    if command.get("stop") is True:
        return ("stop", 0.0)

    sec = command.get("sec")
    if isinstance(sec, bool):
        return None
    try:
        duration = float(sec)
    except (TypeError, ValueError):
        return None
    if not (0 < duration <= MAX_LOCAL_DURATION_SEC):
        return None

    if "pattern" in command and "speed" not in command:
        try:
            pattern = int(command["pattern"])
            level = float(command.get("level", 0.5))
        except (TypeError, ValueError):
            return None
        if pattern < 1 or pattern > 8 or not (0 <= level <= 1):
            return None
        return (cmd_vibrate(pattern, level), duration)

    if "speed" in command and "pattern" not in command:
        try:
            speed = float(command["speed"])
        except (TypeError, ValueError):
            return None
        if not (0 < speed <= 1):
            return None
        return (cmd_scale(speed), duration)

    return None


async def execute_command(command):
    global current_cmd, current_until

    parsed = parse_command(command)
    if parsed is None:
        log("拒绝无效或超出本地限制的指令。")
        return

    frame, duration = parsed

    if frame == "stop":
        current_cmd = None
        current_until = 0.0
        await write_bytes(cmd_scale_stop())
        log("收到停止指令，已发送现有协议中的停止帧。")
        return

    current_cmd = frame
    current_until = time.monotonic() + min(duration, MAX_LOCAL_DURATION_SEC)
    await write_bytes(current_cmd)
    log(f"收到有效指令，最长执行 {duration:g} 秒。")


def blocking_get_command():
    request = urllib.request.Request(
        f"{BRIDGE_URL}/toy-next",
        headers={"x-bridge-secret": BRIDGE_SECRET},
        method="GET",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        payload = response.read(4096)
    return json.loads(payload.decode("utf-8"))


async def command_poll_loop():
    if not BRIDGE_URL or len(BRIDGE_SECRET) < 32:
        log("控制轮询未启动：请检查 BRIDGE_URL 和独立的 BRIDGE_SECRET。")
        return

    while True:
        try:
            command = await asyncio.to_thread(blocking_get_command)
            if isinstance(command, dict) and command:
                log(f"收到云端队列项目：{list(command.keys())}")
                await execute_command(command)
        except urllib.error.HTTPError as exc:
            log(f"云端 HTTP 错误：{exc.code}")
            await asyncio.sleep(2)
        except Exception as exc:
            log(f"云端轮询暂时失败：{exc}")
            await asyncio.sleep(2)

        await asyncio.sleep(POLL_SEC)


async def keepalive_loop():
    global current_cmd, current_until

    while True:
        await asyncio.sleep(KEEPALIVE_SEC)

        if current_cmd is None:
            continue

        if time.monotonic() >= current_until:
            current_cmd = None
            current_until = 0.0
            await write_bytes(cmd_scale_stop())
            log("达到本地时长上限，已发送现有协议中的停止帧。")
            continue

        await write_bytes(current_cmd)


async def ble_loop():
    global client_ref, current_cmd, current_until

    while True:
        log(f"正在扫描名称包含 {DEVICE_NAME_PART} 的 BLE 设备……")
        try:
            devices = await BleakScanner.discover(timeout=6.0)
            device = next(
                (
                    item for item in devices
                    if item.name and DEVICE_NAME_PART in item.name
                ),
                None,
            )

            if device is None:
                log("未发现目标设备，5 秒后重试。")
                await asyncio.sleep(5)
                continue

            log(f"发现 {device.name}，尝试连接……")
            async with BleakClient(device) as client:
                client_ref = client
                log("BLE 已连接。")

                try:
                    await client.start_notify(NOTIFY_UUID, lambda _sender, _data: None)
                except Exception as exc:
                    log(f"通知订阅未启用（不影响基础连接）：{exc}")

                while client.is_connected:
                    await asyncio.sleep(1)

        except Exception as exc:
            log(f"BLE 连接中断：{exc}")
        finally:
            # 断连后丢弃所有活动状态，重连绝不恢复旧动作。
            current_cmd = None
            current_until = 0.0
            client_ref = None

        log("BLE 已断开，等待重连。")
        await asyncio.sleep(2)


async def main():
    if not CONTROL_ENABLED:
        log("安全模式：仅扫描/连接 BLE，不轮询云端指令，也不写入控制数据。")
        await ble_loop()
        return

    if not BRIDGE_URL or len(BRIDGE_SECRET) < 32:
        raise RuntimeError("启用控制前必须配置 BRIDGE_URL 和至少 32 位 BRIDGE_SECRET。")

    log("警告：控制模式已启用。仅在确认协议和停止方式后使用。")
    await asyncio.gather(
        ble_loop(),
        command_poll_loop(),
        keepalive_loop(),
    )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log("用户终止程序。")
