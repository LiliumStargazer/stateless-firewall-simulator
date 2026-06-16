from config_manager import load_config

_data = load_config()

WHITELIST = set(_data["whitelist"])
LLM_SUBNET = set(_data["llm_subnet"])
LAN_INTERFACES = set(_data["lan_interfaces"])
WAN_INTERFACES = set(_data["wan_interfaces"])
