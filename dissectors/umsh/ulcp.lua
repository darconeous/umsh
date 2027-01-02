-- UMSH Spinel-inspired local control protocol (ULCP) over capture UDP ports.

local M = {}

local COMMANDS = {
  [0] = "CMD_NOP",
  [1] = "CMD_RST",
  [2] = "CMD_PROP_GET",
  [3] = "CMD_PROP_SET",
  [4] = "CMD_PROP_INSERT",
  [5] = "CMD_PROP_REMOVE",
  [6] = "CMD_PROP_IS",
  [7] = "CMD_PROP_INSERTED",
  [8] = "CMD_PROP_REMOVED",
  [9] = "CMD_STR_SEND",
  [10] = "CMD_STR_RECV",
  [11] = "CMD_QUEUE_DRAIN",
  [12] = "CMD_SAVE",
  [13] = "CMD_CLEAR",
  [14] = "CMD_RESTORE",
  [15] = "CMD_FACTORY_RESET",
  [16] = "CMD_REBOOT",
  [17] = "CMD_DFU",
  [19] = "CMD_ANNOUNCE",
  [21] = "CMD_PROP_MULTI_GET",
  [22] = "CMD_PROP_MULTI_SET",
  [23] = "CMD_PROP_ARE",
  [24] = "CMD_SESSION_DID_END",
  [25] = "CMD_I2C_TRANSFER",
  [26] = "CMD_I2C_RESULT",
  [27] = "CMD_I2C_SCAN",
  [28] = "CMD_SESSION_START",
  [29] = "CMD_SESSION_DID_START",
}

M.COMMANDS = COMMANDS

-- Which way each command travels. Node Management carries the same grammar
-- over the mesh, where the payload type fixes the direction, so a frame
-- going the wrong way is a violation the dissector can name.
M.COMMAND_TO_DEVICE = {
  [0] = true, [1] = true, [2] = true, [3] = true, [4] = true, [5] = true,
  [9] = true, [11] = true, [12] = true, [13] = true, [14] = true,
  [15] = true, [16] = true, [17] = true, [19] = true,
  [21] = true, [22] = true, [25] = true, [27] = true, [28] = true,
}
M.COMMAND_TO_HOST = {
  [6] = true, [7] = true, [8] = true, [10] = true, [23] = true, [24] = true,
  [26] = true, [29] = true,
}

-- Commands that never ride the Node Management binding in either direction.
-- The session commands concern a local link's session; an administrator over
-- the mesh has none, so neither a request nor a response may carry one, and
-- the direction tables alone would only catch half of them.
M.COMMAND_LOCAL_ONLY = {
  [24] = true, [28] = true, [29] = true,
}

-- Commands whose payload is a property key followed by a value or item.
local KEYED_COMMANDS = {
  [2] = true, [3] = true, [4] = true, [5] = true,
  [6] = true, [7] = true, [8] = true,
}

-- Commands whose payload is a list of length-prefixed key-and-value entries.
local ENTRY_LIST_COMMANDS = {[22] = true, [23] = true}

-- CMD_ANNOUNCE options. Same entry grammar as a multi-set, but the keys
-- are the command's own rather than property identifiers.
local ANNOUNCE_OPTIONS = {
  [1] = "ANNOUNCE_KIND",
  [2] = "ANNOUNCE_FLOOD_HOPS",
  [3] = "ANNOUNCE_FULL_SOURCE",
  [4] = "ANNOUNCE_GROUP",
}

local ANNOUNCE_KINDS = {[0] = "advertisement", [1] = "beacon"}

local PROPERTIES = {
  [0] = "PROP_LAST_STATUS",
  [1] = "PROP_PROTOCOL_VERSION",
  [2] = "PROP_DEV_VERSION",
  [3] = "PROP_INTERFACE_TYPE",
  [4] = "PROP_DEV_MODEL",
  [5] = "PROP_CAPS",
  [6] = "PROP_UPTIME",
  [7] = "PROP_RESET_REASON",
  [8] = "PROP_PANIC_MESSAGE",
  [32] = "PROP_PHY_ENABLED",
  [35] = "PROP_PHY_FREQ",
  [37] = "PROP_PHY_TX_POWER",
  [38] = "PROP_PHY_RSSI",
  [39] = "PROP_PHY_LORA_BW",
  [40] = "PROP_PHY_LORA_SF",
  [41] = "PROP_PHY_LORA_CR",
  [42] = "PROP_PHY_MTU",
  [43] = "PROP_PHY_LORA_SW",
  [44] = "PROP_PHY_T_FRAME",
  [45] = "PROP_PHY_DUTY_CYCLED_RX",
  [46] = "PROP_PHY_RX_GAIN",
  [48] = "PROP_MAC_PROMISCUOUS",
  [49] = "PROP_SAVED",
  [50] = "PROP_MAC_BACKHAUL",
  [51] = "PROP_NODE_MSG_LISTEN",
  [64] = "PROP_DEV_KEY",
  [65] = "PROP_DEV_PRIVATE_KEY",
  [66] = "PROP_DEV_GROUP_KEYS",
  [67] = "PROP_DEV_PEERS",
  [68] = "PROP_DEV_NAME",
  [69] = "PROP_BATTERY",
  [70] = "PROP_MAC_REPEATER_MODE",
  [71] = "PROP_IDENT",
  [72] = "PROP_IDENT_ROLE",
  [73] = "PROP_IDENT_MOBILE",
  [74] = "PROP_MAC_REPEATER_REGIONS",
  [75] = "PROP_MAC_REPEATER_DEFAULT_REGION",
  [76] = "PROP_MAC_REPEATER_MIN_RSSI",
  [77] = "PROP_MAC_REPEATER_MIN_SNR",
  [78] = "PROP_DEV_DISCOVERABLE",
  [79] = "PROP_ALERT",
  [80] = "PROP_ADVERT_INTERVAL",
  [81] = "PROP_BEACON_INTERVAL",
  [82] = "PROP_STARTUP_BEACON",
  [83] = "PROP_IDENT_LOCATION",
  [84] = "PROP_IDENT_ALTITUDE",
  [85] = "PROP_IDENT_CONTACT",
  [86] = "PROP_MAC_REPEATER_STATE",
  [88] = "PROP_GNSS_ENABLED",
  [89] = "PROP_GNSS_LOCATION",
  [90] = "PROP_GNSS_ALTITUDE",
  [91] = "PROP_GNSS_FIX",
  [92] = "PROP_GNSS_PRECISION",
  [93] = "PROP_GNSS_SATELLITES",
  [94] = "PROP_ILLUMINANCE",
  [95] = "PROP_TEMPERATURES",
  [96] = "PROP_HOST_KEY",
  [97] = "PROP_HOST_GROUP_KEYS",
  [98] = "PROP_HOST_PEER_KEYS",
  [99] = "PROP_HOST_RX_FILTERS",
  [100] = "PROP_HOST_AUTO_ACK",
  [101] = "PROP_HOST_RX_QUEUE_COUNT",
  [102] = "PROP_HOST_RX_QUEUE_CAPACITY",
  [103] = "PROP_HOST_RX_QUEUE_DROPPED",
  [104] = "PROP_HOST_MUTED_GROUPS",
  [105] = "PROP_HOST_MUTED_PEERS",
  [4820] = "PROP_PHY_DUTY_NOW",
  [4821] = "PROP_PHY_RX_DUTY",
  [4822] = "PROP_PHY_DUTY_LIMIT",
  [4823] = "PROP_PHY_RX_GAINS",
  [4832] = "PROP_STAT_TX_PACKETS",
  [4833] = "PROP_STAT_TX_CHANNEL_BUSY",
  [4834] = "PROP_STAT_RX_PACKETS",
  [4835] = "PROP_STAT_RX_BAD_CRC",
  [4836] = "PROP_STAT_RX_NON_UMSH",
  [4837] = "PROP_STAT_RX_ACCEPTED",
  [4838] = "PROP_STAT_FORWARDED",
  [4839] = "PROP_STAT_FORWARD_DROPPED",
  [4840] = "PROP_STAT_FORWARD_CANCELLED",
  [4841] = "PROP_STAT_MESHCORE_SEEN",
  [4842] = "PROP_STAT_MESHCORE_FORWARDED_ROUTED",
  [4843] = "PROP_STAT_MESHCORE_FORWARDED_FLOOD",
  [4844] = "PROP_STAT_MESHCORE_DECLINED",
  [4845] = "PROP_STAT_LAN_RX",
  [4846] = "PROP_STAT_LAN_RX_LIMITED",
  [4847] = "PROP_STAT_LAN_RX_MALFORMED",
  [4848] = "PROP_STAT_LAN_EXPORTED",
  [4849] = "PROP_STAT_LAN_EXPORT_DROPPED",
  [4850] = "PROP_STAT_RX_OWN_HINT",
  [4851] = "PROP_STAT_RADIO_RESETS",
  [4852] = "PROP_STAT_HOST_RX_DROPPED",
  [4853] = "PROP_STAT_HOST_OUT_DROPPED",
  [4854] = "PROP_MAC_REPEATERS_HEARD",
  [4864] = "PROP_BLE_PAIRING_PIN",
  [4865] = "PROP_DEV_ADMINS",
  [4866] = "PROP_TIME",
  [4868] = "PROP_GNSS_IDENT_UPDATE",
  [4869] = "PROP_GNSS_IDENT_PRECISION",
  [4870] = "PROP_GNSS_TIME_TRUST",
  [4871] = "PROP_BLE_ENABLED",
  [4872] = "PROP_BLE_BOND_COUNT",
  [4873] = "PROP_BLE_LINK",
  [4874] = "PROP_BLE_PAIRING",
  [4875] = "PROP_DISPLAY_MOTION_WAKE_ENABLED",
  [4876] = "PROP_TEMPERATURE_NAMES",
  [4877] = "PROP_DISPLAY_BRIGHTNESS",
  [4878] = "PROP_KEYBOARD_LIGHT",
  [4879] = "PROP_KEYBOARD_AIDS",
  [4880] = "PROP_WIFI_ENABLED",
  [4881] = "PROP_WIFI_NETWORKS",
  [4882] = "PROP_WIFI_NETWORK",
  [4883] = "PROP_WIFI_SCANNING",
  [4884] = "PROP_WIFI_SCAN_RESULTS",
  [4885] = "PROP_WIFI_LINK",
  [4886] = "PROP_WIFI_RSSI",
  [4887] = "PROP_WIFI_MAC",
  [4888] = "PROP_TZ_RULE",
  [4889] = "PROP_TIME_24H",
  [4890] = "PROP_DISPLAY_TIMEOUT",
  [4891] = "PROP_SOUND_ENABLED",
  [4892] = "PROP_SOUND_VOLUME",
  [4893] = "PROP_SETUP_COMPLETE",
  [4894] = "PROP_TEST_MESSAGE_ALERTS",
  [4895] = "PROP_DIRECTIONS_ENABLED",
  [4896] = "PROP_IPV4_STATE",
  [4897] = "PROP_IPV4_CONFIG",
  [4898] = "PROP_IPV4_ADDRESS",
  [4899] = "PROP_IPV6_STATE",
  [4900] = "PROP_IPV6_CONFIG",
  [4901] = "PROP_IPV6_ADDRESSES",
  [4902] = "PROP_IP_DNS",
  [4903] = "PROP_IP_RESOLVERS",
  [4904] = "PROP_KEYBOARD_REPEAT_DELAY",
  [4905] = "PROP_KEYBOARD_REPEAT_INTERVAL",
  [4906] = "PROP_REFUSE_STRANGERS",
  [4907] = "PROP_LIMITS",
  [4908] = "PROP_LIMITS_PIN",
  [4909] = "PROP_BLE_ADDRESS",
  [4912] = "PROP_WIFI_AP_ENABLED",
  [4913] = "PROP_WIFI_AP_CONFIG",
  [4914] = "PROP_WIFI_AP_STATE",
  [4915] = "PROP_WIFI_AP_CLIENTS",
  [4960] = "PROP_I2C_BUSES",
  [4961] = "PROP_I2C_DEVICES",
  [4976] = "PROP_MESHCORE_FORWARDING_ENABLED",
  [4977] = "PROP_MESHCORE_REGION_POLICY",
  [4978] = "PROP_MESHCORE_REGIONS",
  [4992] = "PROP_LAN_BEARER_ENABLED",
  [4993] = "PROP_LAN_BEARER_GROUP",
  [4994] = "PROP_LAN_BEARER_INGRESS_LIMIT",
  [4995] = "PROP_LAN_BEARER_STATE",
  [5008] = "PROP_NODE_MSG_TYPES",
  [5009] = "PROP_NODE_MSG_MTU",
  [5010] = "PROP_UART_WINDOW",
}

local STREAMS = {[113] = "STR_PHY_RAW", [114] = "STR_NODE_MSG"}

-- STR_NODE_MSG metadata: kinds, and the options each direction carries.
local NODE_MSG_KINDS = {
  [0] = "unicast", [1] = "broadcast", [2] = "group unicast", [3] = "multicast",
}
local NODE_MSG_TX_OPTIONS = {
  [1] = "TX_OPT_FLOOD_HOPS", [2] = "TX_OPT_SOURCE_ROUTE", [3] = "TX_OPT_TX_POWER",
}
local NODE_MSG_RX_OPTIONS = {
  [1] = "RX_OPT_RSSI", [2] = "RX_OPT_SNR", [3] = "RX_OPT_TRACE",
}

-- CMD_SESSION_DID_END payload. Unassigned values are reserved rather than
-- malformed, so an unknown one renders as its number.
local SESSION_END_REASONS = {
  [0] = "frame lost",
  [1] = "owed frame discarded",
}

-- CMD_I2C_TRANSFER operation kinds.
local I2C_OP_KINDS = {
  [0] = "write",
  [1] = "read",
}

-- CMD_I2C_SCAN's default range when the request names none.
local I2C_SCAN_DEFAULT_FIRST, I2C_SCAN_DEFAULT_LAST = 0x08, 0x77

local proto = Proto("umsh.ulcp", "UMSH ULCP")
local CAPABILITIES = {
  [8] = "CAP_WRITABLE_RAW_STREAM",
  [16] = "CAP_PHY_DUTY_LIMIT",
  [515] = "CAP_PHY_LORA",
  [32] = "CAP_HOST_FILTER",
  [33] = "CAP_HOST_RX_QUEUE",
  [34] = "CAP_HOST_KEYS",
  [35] = "CAP_HOST_AUTO_ACK",
  [36] = "CAP_SAVE",
  [37] = "CAP_DEV_IDENTITY",
  [38] = "CAP_DEV_NAME",
  [39] = "CAP_BATTERY",
  [40] = "CAP_REPEATER",
  [41] = "CAP_IDENT",
  [42] = "CAP_ALERT",
  [43] = "CAP_ADMIN",
  [44] = "CAP_TIME",
  [45] = "CAP_GNSS",
  [46] = "CAP_ADVERT",
  [47] = "CAP_ILLUMINANCE",
  [48] = "CAP_MAC_BACKHAUL",
  [49] = "CAP_CMD_MULTI",
  [50] = "CAP_BLE",
  [51] = "CAP_REBOOT",
  [52] = "CAP_STATS",
  [53] = "CAP_WIFI_SCAN",
  [54] = "CAP_WIFI",
  [55] = "CAP_IPV4",
  [56] = "CAP_IPV6",
  [57] = "CAP_WIFI_AP",
  [58] = "CAP_BRIDGE_CLIENT",
  [59] = "CAP_DISPLAY_MOTION_WAKE",
  [60] = "CAP_I2C",
  [61] = "CAP_TEMPERATURE",
  [62] = "CAP_MESHCORE_FORWARDER",
  [63] = "CAP_LAN_BEARER",
  [64] = "CAP_LIMITS",
  [67] = "CAP_NODE_MSG",
}

local f = {}
f.direction = ProtoField.string("umsh.ulcp.direction", "Direction")
f.header = ProtoField.uint8("umsh.ulcp.header", "Header", base.HEX)
f.flag = ProtoField.uint8("umsh.ulcp.flag", "Flag", base.DEC, nil, 0xc0)
f.reserved = ProtoField.uint8("umsh.ulcp.reserved", "Reserved", base.HEX, nil, 0x38)
f.tid = ProtoField.uint8("umsh.ulcp.tid", "Transaction ID", base.DEC, nil, 0x07)
f.command = ProtoField.uint8("umsh.ulcp.command", "Command", base.DEC, COMMANDS)
local DFU_MODES = {[0] = "Default", [1] = "Serial/USB-CDC", [2] = "UF2", [3] = "BLE"}
f.dfu_mode = ProtoField.uint8("umsh.ulcp.dfu_mode", "DFU method", base.DEC, DFU_MODES)
f.property = ProtoField.uint32("umsh.ulcp.property", "Property", base.DEC, PROPERTIES)
f.capability = ProtoField.uint32("umsh.ulcp.capability", "Capability", base.DEC, CAPABILITIES)
f.property_value = ProtoField.bytes("umsh.ulcp.property_value", "Property Value")
f.entry = ProtoField.bytes("umsh.ulcp.entry", "Entry")
f.entry_length = ProtoField.uint32("umsh.ulcp.entry_length", "Entry Length", base.DEC)
f.announce_option = ProtoField.uint32(
  "umsh.ulcp.announce_option", "Announce Option", base.DEC, ANNOUNCE_OPTIONS)
f.stream = ProtoField.uint32("umsh.ulcp.stream", "Stream", base.DEC, STREAMS)
f.data_length = ProtoField.uint16("umsh.ulcp.data_length", "Data Length", base.DEC)
f.stream_data = ProtoField.bytes("umsh.ulcp.stream_data", "Stream Data")
f.metadata = ProtoField.bytes("umsh.ulcp.metadata", "Metadata")
f.rx_rssi = ProtoField.int16("umsh.ulcp.rx.rssi", "RX RSSI (dBm)", base.DEC)
f.rx_lqi = ProtoField.uint8("umsh.ulcp.rx.lqi", "RX LQI", base.DEC)
f.rx_snr = ProtoField.int16("umsh.ulcp.rx.snr_cb", "RX SNR (centibels)", base.DEC)
f.rx_flags = ProtoField.uint8("umsh.ulcp.rx.flags", "RX Flags", base.HEX)
f.rx_flag_buffered = ProtoField.bool("umsh.ulcp.rx.flags.buffered", "Buffered", 8, nil, 0x01)
f.rx_flag_acked = ProtoField.bool("umsh.ulcp.rx.flags.acked", "Acknowledged", 8, nil, 0x02)
f.rx_flag_self_tx = ProtoField.bool("umsh.ulcp.rx.flags.self_tx", "Self-transmitted", 8, nil, 0x04)
f.rx_age = ProtoField.uint32("umsh.ulcp.rx.age_s", "RX Age (seconds)", base.DEC)
f.tx_power = ProtoField.int8("umsh.ulcp.tx.power", "TX Power (dBm)", base.DEC)
f.tx_flags = ProtoField.uint8("umsh.ulcp.tx.flags", "TX Flags", base.HEX)
f.node_kind = ProtoField.uint8(
  "umsh.ulcp.node_msg.kind", "Kind", base.DEC, NODE_MSG_KINDS)
f.node_tx_flags = ProtoField.uint8("umsh.ulcp.node_msg.tx_flags", "TX Flags", base.HEX)
f.node_tx_flag_ack = ProtoField.bool(
  "umsh.ulcp.node_msg.tx_flags.ack", "Acknowledgment requested", 8, nil, 0x01)
f.node_tx_flag_full_source = ProtoField.bool(
  "umsh.ulcp.node_msg.tx_flags.full_source", "Full source", 8, nil, 0x02)
f.node_tx_flag_signed = ProtoField.bool(
  "umsh.ulcp.node_msg.tx_flags.signed", "Signed", 8, nil, 0x04)
f.node_rx_flags = ProtoField.uint8("umsh.ulcp.node_msg.rx_flags", "RX Flags", base.HEX)
f.node_rx_flag_src_key = ProtoField.bool(
  "umsh.ulcp.node_msg.rx_flags.src_key", "Source is a key", 8, nil, 0x01)
f.node_rx_flag_sender_auth = ProtoField.bool(
  "umsh.ulcp.node_msg.rx_flags.sender_auth", "Sender authenticated", 8, nil, 0x02)
f.node_rx_flag_acked = ProtoField.bool(
  "umsh.ulcp.node_msg.rx_flags.acked", "Acknowledged", 8, nil, 0x04)
f.node_rx_flag_gap = ProtoField.bool(
  "umsh.ulcp.node_msg.rx_flags.gap", "Gap", 8, nil, 0x08)
f.node_rx_flag_redelivered = ProtoField.bool(
  "umsh.ulcp.node_msg.rx_flags.redelivered", "Redelivered", 8, nil, 0x10)
f.node_group = ProtoField.bytes("umsh.ulcp.node_msg.group", "Group")
f.node_peer = ProtoField.bytes("umsh.ulcp.node_msg.peer", "Peer")
f.node_source = ProtoField.bytes("umsh.ulcp.node_msg.source", "Source")
f.node_tx_option = ProtoField.uint32(
  "umsh.ulcp.node_msg.tx_option", "Option", base.DEC, NODE_MSG_TX_OPTIONS)
f.node_rx_option = ProtoField.uint32(
  "umsh.ulcp.node_msg.rx_option", "Option", base.DEC, NODE_MSG_RX_OPTIONS)
f.node_payload_type = ProtoField.uint8(
  "umsh.ulcp.node_msg.payload_type", "Payload Type", base.DEC)
f.session_end_reason = ProtoField.uint32(
  "umsh.ulcp.session_end_reason", "Session End Reason", base.DEC,
  SESSION_END_REASONS)
f.i2c_bus = ProtoField.uint8("umsh.ulcp.i2c.bus", "I2C Bus", base.DEC)
f.i2c_address = ProtoField.uint8("umsh.ulcp.i2c.address", "I2C Address", base.HEX)
f.i2c_op = ProtoField.bytes("umsh.ulcp.i2c.op", "I2C Operation")
f.i2c_op_kind = ProtoField.uint8("umsh.ulcp.i2c.op.kind", "Kind", base.DEC, I2C_OP_KINDS)
f.i2c_op_length = ProtoField.uint32("umsh.ulcp.i2c.op.length", "Length", base.DEC)
f.i2c_op_data = ProtoField.bytes("umsh.ulcp.i2c.op.data", "Data")
f.i2c_first = ProtoField.uint8("umsh.ulcp.i2c.first", "First Address", base.HEX)
f.i2c_last = ProtoField.uint8("umsh.ulcp.i2c.last", "Last Address", base.HEX)
f.i2c_result = ProtoField.bytes("umsh.ulcp.i2c.result", "I2C Result")
f.payload = ProtoField.bytes("umsh.ulcp.payload", "Payload")
proto.fields = f

local malformed = ProtoExpert.new(
  "umsh.ulcp.malformed", "Malformed ULCP frame",
  expert.group.MALFORMED, expert.severity.ERROR)
proto.experts = {malformed}

local function decode_pui(buf, offset)
  local value, shift = 0, 0
  for i = 0, 2 do
    if offset + i >= buf:len() then return nil, 0 end
    local byte = buf(offset + i, 1):uint()
    value = value | ((byte & 0x7f) << shift)
    if (byte & 0x80) == 0 then return value, i + 1 end
    shift = shift + 7
  end
  return nil, 0
end

local function add_capabilities(parent, value)
  local offset = 0
  while offset < value:len() do
    local capability, consumed = decode_pui(value, offset)
    if not capability then return end
    parent:add(f.capability, value(offset, consumed), capability)
    offset = offset + consumed
  end
end

local function add_malformed(item, message)
  item:add_proto_expert_info(malformed, message)
end

-- STR_NODE_MSG metadata: kind, flags, the addresses the kind calls for,
-- then options in the multi-set entry form. `send` selects the CMD_STR_SEND
-- layout; otherwise it is CMD_STR_RECV's.
local function dissect_node_msg_metadata(metadata, root, send)
  if metadata:len() < 2 then
    add_malformed(root, "truncated node message metadata")
    return
  end
  local kind = metadata(0, 1):uint()
  root:add(f.node_kind, metadata(0, 1))
  local flags = metadata(1, 1):uint()
  local pos = 2
  if send then
    local item = root:add(f.node_tx_flags, metadata(1, 1))
    item:add(f.node_tx_flag_ack, metadata(1, 1))
    item:add(f.node_tx_flag_full_source, metadata(1, 1))
    item:add(f.node_tx_flag_signed, metadata(1, 1))
  else
    local item = root:add(f.node_rx_flags, metadata(1, 1))
    item:add(f.node_rx_flag_src_key, metadata(1, 1))
    item:add(f.node_rx_flag_sender_auth, metadata(1, 1))
    item:add(f.node_rx_flag_acked, metadata(1, 1))
    item:add(f.node_rx_flag_gap, metadata(1, 1))
    item:add(f.node_rx_flag_redelivered, metadata(1, 1))
  end
  if NODE_MSG_KINDS[kind] == nil then
    add_malformed(root, "unknown node message kind")
    return
  end
  local fields = {}
  if kind & 2 ~= 0 then fields[#fields + 1] = {f.node_group, 16} end
  if send then
    if kind & 1 == 0 then fields[#fields + 1] = {f.node_peer, 32} end
  else
    fields[#fields + 1] = {f.node_source, (flags & 1 ~= 0) and 32 or 3}
  end
  for _, field in ipairs(fields) do
    if pos + field[2] > metadata:len() then
      add_malformed(root, "node message address exceeds frame")
      return
    end
    root:add(field[1], metadata(pos, field[2]))
    pos = pos + field[2]
  end
  local names = send and NODE_MSG_TX_OPTIONS or NODE_MSG_RX_OPTIONS
  local option_field = send and f.node_tx_option or f.node_rx_option
  while pos < metadata:len() do
    local entry_len, consumed = decode_pui(metadata, pos)
    if not entry_len or pos + consumed + entry_len > metadata:len() then
      add_malformed(root, "truncated or malformed option")
      return
    end
    local body = pos + consumed
    local entry = root:add(f.entry, metadata(pos, consumed + entry_len))
    local key, key_consumed = decode_pui(metadata, body)
    if not key or key_consumed > entry_len then
      add_malformed(entry, "truncated or malformed option key")
      return
    end
    entry:add(option_field, metadata(body, key_consumed), key)
    local value_len = entry_len - key_consumed
    local value = metadata(body + key_consumed, value_len)
    local name = names[key] or string.format("OPTION_%d", key)
    local rendered
    if value_len > 0 then
      entry:add(f.property_value, value)
    end
    if send and key == 3 and value_len == 1 then
      rendered = string.format("%d dBm", value:int())
    elseif not send and key == 1 and value_len == 1 then
      rendered = value:uint() == 0xFF and "unsupported"
        or string.format("%d dBm", -value:uint())
    elseif not send and key == 2 and value_len == 2 then
      rendered = value:le_int() == -32768 and "unsupported"
        or string.format("%d cB", value:le_int())
    elseif key == (send and 2 or 3) then
      rendered = string.format("%d hints", value_len // 2)
    elseif value_len == 1 then
      rendered = string.format("%d", value:uint())
    else
      rendered = string.format("%d octets", value_len)
    end
    entry:set_text(string.format("%s = %s", name, rendered))
    pos = body + entry_len
  end
end

-- Dissect one ULCP frame into `tree`, returning the summary line.
--
-- Split out from proto.dissector so that Node Management payloads can reuse
-- it over the mesh, where the direction comes from the payload type rather
-- than from a UDP port, and the protocol column belongs to whoever called us.
local function dissect_frame(buf, pinfo, tree, direction)
  local root = tree:add(proto, buf())
  root:add(f.direction, direction)

  if buf:len() < 2 then
    add_malformed(root, "frame is shorter than header + command")
    return
  end
  local header = buf(0, 1):uint()
  root:add(f.header, buf(0, 1))
  root:add(f.flag, buf(0, 1))
  root:add(f.reserved, buf(0, 1))
  root:add(f.tid, buf(0, 1))
  if (header & 0xc0) ~= 0x80 or (header & 0x38) ~= 0 then
    add_malformed(root, "invalid ULCP header flag/reserved bits")
  end

  local command = buf(1, 1):uint()
  root:add(f.command, buf(1, 1))
  local command_name = COMMANDS[command] or string.format("CMD_%d", command)
  local info = string.format("%s %s TID=%d", direction, command_name, header & 0x07)

  if KEYED_COMMANDS[command] then
    local key, consumed = decode_pui(buf, 2)
    if not key then
      add_malformed(root, "truncated or malformed property key")
    else
      root:add(f.property, buf(2, consumed), key)
      info = info .. " " .. (PROPERTIES[key] or string.format("PROP_%d", key))
      local value_offset = 2 + consumed
      if value_offset < buf:len() then
        root:add(f.property_value, buf(value_offset))
        if command == 6 and key == 5 then add_capabilities(root, buf(value_offset):tvb()) end
      end
    end
  elseif command == 17 then
    if buf:len() > 3 then
      add_malformed(root, "CMD_DFU accepts at most one mode byte")
    elseif buf:len() == 3 then
      local mode = buf(2, 1):uint()
      root:add(f.dfu_mode, buf(2, 1))
      info = info .. " " .. (DFU_MODES[mode] or "Undefined DFU method")
      if not DFU_MODES[mode] then add_malformed(root, "undefined DFU method") end
    else
      info = info .. " Default"
    end
  elseif command == 21 then
    -- CMD_PROP_MULTI_GET: property keys one after another, no delimiters.
    local pos, names, stopped = 2, {}, false
    while pos < buf:len() do
      local key, consumed = decode_pui(buf, pos)
      if not key then
        add_malformed(root, "truncated or malformed property key")
        stopped = true
        break
      end
      root:add(f.property, buf(pos, consumed), key)
      names[#names + 1] = PROPERTIES[key] or string.format("PROP_%d", key)
      pos = pos + consumed
    end
    if #names > 0 then
      info = info .. " " .. table.concat(names, ", ")
    elseif not stopped then
      -- The list is empty rather than broken: nothing was asked for.
      add_malformed(root, "CMD_PROP_MULTI_GET carries no property keys")
    end
  elseif ENTRY_LIST_COMMANDS[command] then
    -- CMD_PROP_MULTI_SET / CMD_PROP_ARE: entries of the combined key and
    -- value length as a PUI, the property key as a PUI, then the value.
    local pos, count, names, stopped = 2, 0, {}, false
    while pos < buf:len() do
      local entry_len, consumed = decode_pui(buf, pos)
      if not entry_len then
        add_malformed(root, "truncated or malformed entry length")
        stopped = true
        break
      end
      local body = pos + consumed
      if body + entry_len > buf:len() then
        add_malformed(root:add(f.entry_length, buf(pos, consumed), entry_len),
                      "entry length exceeds frame")
        stopped = true
        break
      end

      count = count + 1
      local entry = root:add(f.entry, buf(pos, consumed + entry_len))
      entry:add(f.entry_length, buf(pos, consumed), entry_len)

      local key, key_consumed = decode_pui(buf, body)
      if not key or key_consumed > entry_len then
        entry:set_text(string.format("Entry %d (%d bytes)", count, entry_len))
        add_malformed(entry, "truncated or malformed property key")
      else
        local name = PROPERTIES[key] or string.format("PROP_%d", key)
        entry:add(f.property, buf(body, key_consumed), key)
        entry:set_text(string.format("Entry %d: %s (%d byte value)",
                                     count, name, entry_len - key_consumed))
        if key_consumed < entry_len then
          entry:add(f.property_value, buf(body + key_consumed, entry_len - key_consumed))
          if command == 23 and key == 5 then
            add_capabilities(entry, buf(body + key_consumed, entry_len - key_consumed):tvb())
          end
        end
        names[#names + 1] = name
      end
      pos = body + entry_len
    end
    if #names > 0 then
      info = info .. " " .. table.concat(names, ", ")
    elseif count == 0 and not stopped then
      add_malformed(root, string.format("%s carries no entries", command_name))
    end
  elseif command == 19 then
    -- CMD_ANNOUNCE: the multi-set entry grammar carrying the command's
    -- own options. An empty list is a valid request with every default,
    -- so it is never flagged.
    local pos, count, summary, stopped = 2, 0, {}, false
    while pos < buf:len() do
      local entry_len, consumed = decode_pui(buf, pos)
      if not entry_len then
        add_malformed(root, "truncated or malformed option length")
        stopped = true
        break
      end
      local body = pos + consumed
      if body + entry_len > buf:len() then
        add_malformed(root:add(f.entry_length, buf(pos, consumed), entry_len),
                      "option length exceeds frame")
        stopped = true
        break
      end

      count = count + 1
      local entry = root:add(f.entry, buf(pos, consumed + entry_len))
      entry:add(f.entry_length, buf(pos, consumed), entry_len)

      local key, key_consumed = decode_pui(buf, body)
      if not key or key_consumed > entry_len then
        entry:set_text(string.format("Option %d (%d bytes)", count, entry_len))
        add_malformed(entry, "truncated or malformed option key")
      else
        local name = ANNOUNCE_OPTIONS[key] or string.format("ANNOUNCE_%d", key)
        entry:add(f.announce_option, buf(body, key_consumed), key)
        local value_len = entry_len - key_consumed
        local value_offset = body + key_consumed
        local rendered
        if value_len > 0 then
          entry:add(f.property_value, buf(value_offset, value_len))
          if value_len == 1 then
            local byte = buf(value_offset, 1):uint()
            if key == 1 then
              rendered = ANNOUNCE_KINDS[byte] or string.format("kind %d", byte)
            elseif key == 3 then
              rendered = byte ~= 0 and "full source" or "source hint"
            else
              rendered = string.format("%d", byte)
            end
          else
            -- Wider values (a short group ID) are shown by the
            -- Property Value line beneath; naming the width here keeps
            -- the label the same shape as a multi-set entry's.
            rendered = string.format("%d octets", value_len)
          end
        end
        entry:set_text(rendered and string.format("Option %d: %s = %s", count, name, rendered)
                       or string.format("Option %d: %s", count, name))
        summary[#summary + 1] = rendered and (name .. "=" .. rendered) or name
      end
      pos = body + entry_len
    end
    if #summary > 0 then
      info = info .. " " .. table.concat(summary, ", ")
    elseif count == 0 and not stopped then
      -- Every option at its default: an advertisement to the device's
      -- own neighbors.
      info = info .. " (defaults)"
    end
  elseif command == 9 or command == 10 then
    local stream, consumed = decode_pui(buf, 2)
    if not stream or 2 + consumed + 2 > buf:len() then
      add_malformed(root, "truncated or malformed stream envelope")
    else
      root:add(f.stream, buf(2, consumed), stream)
      local length_offset = 2 + consumed
      local data_length = buf(length_offset, 2):le_uint()
      root:add_le(f.data_length, buf(length_offset, 2))
      local data_offset = length_offset + 2
      if data_offset + data_length > buf:len() then
        add_malformed(root, "stream data length exceeds frame")
      else
        local data = buf(data_offset, data_length)
        local data_item = root:add(f.stream_data, data)
        local metadata_offset = data_offset + data_length
        if metadata_offset < buf:len() then
          local metadata = buf(metadata_offset)
          local metadata_item = root:add(f.metadata, metadata)
          if stream == 114 then
            dissect_node_msg_metadata(metadata, metadata_item, command == 9)
          elseif stream ~= 113 then
            -- Another stream's metadata is shown as its octets.
          elseif command == 10 and metadata:len() >= 4 then
            local encoded_rssi = metadata(0, 1):uint()
            if encoded_rssi ~= 0xff then
              metadata_item:add(f.rx_rssi, metadata(0, 1), -encoded_rssi)
            end
            if metadata(1, 1):uint() ~= 0 then
              metadata_item:add(f.rx_lqi, metadata(1, 1))
            end
            if metadata(2, 2):le_int() ~= -32768 then
              metadata_item:add_le(f.rx_snr, metadata(2, 2))
            end
            if metadata:len() >= 5 then
              local flags_item = metadata_item:add(f.rx_flags, metadata(4, 1))
              flags_item:add(f.rx_flag_buffered, metadata(4, 1))
              flags_item:add(f.rx_flag_acked, metadata(4, 1))
              flags_item:add(f.rx_flag_self_tx, metadata(4, 1))
            end
            if metadata:len() >= 9 then
              metadata_item:add_le(f.rx_age, metadata(5, 4))
            end
          elseif command == 9 and metadata:len() >= 2 then
            metadata_item:add(f.tx_power, metadata(0, 1))
            metadata_item:add(f.tx_flags, metadata(1, 1))
          end
        end
        info = info .. " " .. (STREAMS[stream] or string.format("STR_%d", stream))
        if stream == 114 and data_length > 0 then
          data_item:add(f.node_payload_type, data(0, 1))
        end
        if stream == 113 and data_length > 0 then
          local umsh = Dissector.get("umsh")
          if umsh then pcall(umsh.call, umsh, data:tvb(), pinfo, data_item) end
          pinfo.cols.protocol = "UMSH-ULCP"
        end
      end
    end
  elseif command == 25 then
    -- CMD_I2C_TRANSFER: bus, 7-bit address, then the operation list. A
    -- read operation carries only its length; a write carries its data.
    if buf:len() < 4 then
      add_malformed(root, "truncated I2C transfer")
    else
      local bus, addr = buf(2, 1):uint(), buf(3, 1):uint()
      root:add(f.i2c_bus, buf(2, 1))
      local addr_item = root:add(f.i2c_address, buf(3, 1))
      if addr > 0x7f then
        add_malformed(addr_item, "address is not 7-bit")
      end
      local pos, count, written, read, stopped = 4, 0, 0, 0, false
      while pos < buf:len() do
        local kind = buf(pos, 1):uint()
        local len, consumed = decode_pui(buf, pos + 1)
        if not len then
          add_malformed(root, "truncated or malformed operation length")
          stopped = true
          break
        end
        local data_len = kind == 0 and len or 0
        local total = 1 + consumed + data_len
        if pos + total > buf:len() then
          add_malformed(root, "operation data exceeds frame")
          stopped = true
          break
        end
        count = count + 1
        local op = root:add(f.i2c_op, buf(pos, total))
        op:add(f.i2c_op_kind, buf(pos, 1))
        op:add(f.i2c_op_length, buf(pos + 1, consumed), len)
        if kind == 0 then
          written = written + len
          if len > 0 then op:add(f.i2c_op_data, buf(pos + 1 + consumed, len)) end
          op:set_text(string.format("Operation %d: write %d octets", count, len))
        elseif kind == 1 then
          read = read + len
          op:set_text(string.format("Operation %d: read %d octets", count, len))
        else
          op:set_text(string.format("Operation %d: kind %d", count, kind))
          add_malformed(op, "unknown operation kind")
        end
        if len == 0 then
          add_malformed(op, "zero-length operation")
        end
        pos = pos + total
      end
      if count == 0 and not stopped then
        add_malformed(root, "transfer carries no operations")
      end
      info = info .. string.format(" bus %d addr 0x%02x (%d ops, %d written, %d read)",
                                   bus, addr, count, written, read)
    end
  elseif command == 27 then
    -- CMD_I2C_SCAN: bus, optionally the first and last address to probe.
    local len = buf:len() - 2
    if len ~= 1 and len ~= 3 then
      add_malformed(root, "scan carries a bus and optionally a range")
      if len > 0 then root:add(f.payload, buf(2)) end
    else
      root:add(f.i2c_bus, buf(2, 1))
      local first, last = I2C_SCAN_DEFAULT_FIRST, I2C_SCAN_DEFAULT_LAST
      if len == 3 then
        first, last = buf(3, 1):uint(), buf(4, 1):uint()
        root:add(f.i2c_first, buf(3, 1))
        local last_item = root:add(f.i2c_last, buf(4, 1))
        if first > last or last > 0x7f then
          add_malformed(last_item, "range is not ascending within 7 bits")
        end
      end
      info = info .. string.format(" bus %d 0x%02x..0x%02x", buf(2, 1):uint(), first, last)
    end
  elseif command == 26 then
    -- CMD_I2C_RESULT: read data or scanned addresses, shaped by the
    -- request it answers, which this frame does not name.
    local len = buf:len() - 2
    if len > 0 then root:add(f.i2c_result, buf(2)) end
    info = info .. string.format(" (%d octets)", len)
  elseif command == 24 then
    local reason, consumed = decode_pui(buf, 2)
    if not reason then
      add_malformed(root, "truncated or malformed session end reason")
    else
      root:add(f.session_end_reason, buf(2, consumed), reason)
      info = info .. " " ..
        (SESSION_END_REASONS[reason] or string.format("reason %d", reason))
    end
  elseif buf:len() > 2 then
    root:add(f.payload, buf(2))
  end

  return info
end

M.dissect_frame = dissect_frame

function proto.dissector(buf, pinfo, tree)
  pinfo.cols.protocol = "UMSH-ULCP"
  local src_port = tonumber(tostring(pinfo.src_port)) or 0
  local direction = src_port == 15057 and "Host → Device" or "Device → Host"
  local info = dissect_frame(buf, pinfo, tree, direction)
  if info then pinfo.cols.info = info end
end

function M.register()
  local udp = DissectorTable.get("udp.port")
  udp:add(15057, proto)
  udp:add(15058, proto)
end

return M
