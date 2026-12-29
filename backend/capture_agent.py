import os
import time
import threading
import subprocess
from datetime import datetime, timezone

import requests

API = os.getenv(
    "NETSHIELD_API",
    "https://springboard-proj-backend.onrender.com/api/v1/capture-agent"
)
TOKEN = os.getenv("CAPTURE_AGENT_TOKEN", "")
TSHARK = os.getenv(
    "TSHARK_PATH",
    r"C:\Program Files\Wireshark\tshark.exe"
)

FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "_ws.col.Protocol", "tcp.srcport", "tcp.dstport",
    "udp.srcport", "udp.dstport", "frame.len", "frame.protocols",
]

session = requests.Session()
session.headers.update({"X-Agent-Token": TOKEN})
active_process = None
active_capture_id = None
active_interface_name = None
stop_event = threading.Event()


def get_interfaces():
    result = subprocess.run(
        [TSHARK, "-D"], capture_output=True, text=True, check=True
    )
    interfaces = []
    for line in result.stdout.splitlines():
        if ". " not in line:
            continue
        index_text, rest = line.split(". ", 1)
        if " (" in rest and rest.endswith(")"):
            device, name = rest.rsplit(" (", 1)
            name = name[:-1]
        else:
            device, name = rest, rest
        try:
            interfaces.append({
                "index": int(index_text.strip()),
                "name": name,
                "device": device.strip(),
            })
        except ValueError:
            continue
    return interfaces


def heartbeat(interfaces):
    session.post(
        f"{API}/agent/heartbeat",
        json={
            "interfaces": interfaces,
            "active_capture_id": active_capture_id,
        },
        timeout=15,
    ).raise_for_status()


def upload_batch(capture_id, batch):
    if batch:
        session.post(
            f"{API}/agent/packets",
            json={"capture_id": capture_id, "packets": batch},
            timeout=30,
        ).raise_for_status()


def capture_reader(process, capture_id, interface_name):
    batch = []
    for line in iter(process.stdout.readline, ""):
        if stop_event.is_set():
            break
        values = line.rstrip("\r\n").split("\t")
        values += [""] * (12 - len(values))
        try:
            timestamp = datetime.fromtimestamp(
                float(values[0]), tz=timezone.utc
            ).isoformat()
            packet = {
                "captured_at": timestamp,
                "source_ip": values[1] or values[3] or None,
                "destination_ip": values[2] or values[4] or None,
                "protocol": values[5] or "UNKNOWN",
                "source_port": int(values[6] or values[8]) if (values[6] or values[8]) else None,
                "destination_port": int(values[7] or values[9]) if (values[7] or values[9]) else None,
                "packet_length": int(values[10] or 0),
                "protocol_stack": values[11] or None,
                "interface_name": interface_name,
            }
            batch.append(packet)
            if len(batch) >= 50:
                upload_batch(capture_id, batch)
                batch = []
        except (ValueError, requests.RequestException) as exc:
            print("Packet processing/upload error:", exc)

    if batch:
        try:
            upload_batch(capture_id, batch)
        except requests.RequestException as exc:
            print("Final packet upload failed:", exc)


def start_capture(command):
    global active_process, active_capture_id, active_interface_name

    interface = command["interface"]
    capture_id = command["capture_id"]

    args = [
        TSHARK, "-i", interface["device"], "-l", "-n", "-T", "fields",
        "-E", "separator=\t",
    ]
    for field in FIELDS:
        args.extend(["-e", field])

    active_process = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )
    active_capture_id = capture_id
    active_interface_name = interface["name"]
    stop_event.clear()

    threading.Thread(
        target=capture_reader,
        args=(active_process, capture_id, active_interface_name),
        daemon=True,
    ).start()

    print(f"Capturing on {active_interface_name} (session #{capture_id})")


def stop_capture():
    global active_process, active_capture_id, active_interface_name

    capture_id = active_capture_id
    if active_process:
        stop_event.set()
        active_process.terminate()
        try:
            active_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            active_process.kill()

    if capture_id:
        try:
            session.post(
                f"{API}/agent/capture-stopped",
                params={"capture_id": capture_id},
                timeout=15,
            ).raise_for_status()
        except requests.RequestException as exc:
            print("Could not update stopped status:", exc)

    active_process = None
    active_capture_id = None
    active_interface_name = None
    stop_event.clear()
    print("Capture stopped.")


def main():
    if not TOKEN:
        raise RuntimeError("Set CAPTURE_AGENT_TOKEN before running the agent.")
    if not os.path.isfile(TSHARK):
        raise RuntimeError(f"TShark not found at: {TSHARK}")

    interfaces = get_interfaces()
    print("Windows capture agent started.")
    print("Interfaces:", interfaces)

    while True:
        try:
            interfaces = get_interfaces()
            heartbeat(interfaces)

            response = session.get(f"{API}/agent/commands", timeout=15)
            response.raise_for_status()

            for command in response.json().get("commands", []):
                if command["action"] == "start" and not active_capture_id:
                    start_capture(command)
                elif command["action"] == "stop" and command["capture_id"] == active_capture_id:
                    stop_capture()

        except requests.RequestException as exc:
            print("Backend connection error:", exc)
        except Exception as exc:
            print("Agent error:", exc)

        time.sleep(3)


if __name__ == "__main__":
    main()