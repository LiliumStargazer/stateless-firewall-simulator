import ipaddress
import json
from pathlib import Path

CONFIG_FILE = Path("config.json")

DEFAULT_CONFIG = {
    "whitelist": ["203.0.113.5", "203.0.113.6", "198.51.100.10"],
    "llm_subnet": ["203.0.113.0/24", "198.51.100.0/24"],
    "lan_interfaces": ["lan0", "lan1", "lan2"],
    "wan_interfaces": ["wan0"],
}


def load_config() -> dict:
    if not CONFIG_FILE.exists():
        save_config(DEFAULT_CONFIG)
        return DEFAULT_CONFIG
    with open(CONFIG_FILE) as f:
        return json.load(f)


def save_config(data: dict) -> None:
    with open(CONFIG_FILE, "w") as f:
        json.dump(data, f, indent=2)


def add_to_whitelist(ip: str) -> None:
    data = load_config()
    if ip not in data["whitelist"]:
        data["whitelist"].append(ip)
        save_config(data)


def remove_from_whitelist(ip: str) -> None:
    data = load_config()
    data["whitelist"] = [x for x in data["whitelist"] if x != ip]
    save_config(data)


def add_to_llm_subnet(subnet: str) -> None:
    data = load_config()
    if subnet not in data["llm_subnet"]:
        data["llm_subnet"].append(subnet)
        save_config(data)


def remove_from_llm_subnet(subnet: str) -> None:
    data = load_config()
    data["llm_subnet"] = [x for x in data["llm_subnet"] if x != subnet]
    save_config(data)


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_valid_subnet(subnet: str) -> bool:
    try:
        ipaddress.ip_network(subnet, strict=False)
        return True
    except ValueError:
        return False


def get_config_list(configname: str) -> list:
    config: dict = load_config()
    return config.get(configname, [])
