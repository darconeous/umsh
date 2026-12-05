-- UMSH application-layer sub-dissectors
-- Dispatches on the first byte of the (decrypted) payload.
-- Called from umsh.lua after MIC verification / decryption.

local M = {}

local base58 = require("base58")

-- ──────────────────────────────────────────────────────────────────────────
-- Payload type registry
-- ──────────────────────────────────────────────────────────────────────────
local PAYLOAD_TYPES = {
  [0x00] = "Unspecified",
  [0x01] = "Node Identity",
  [0x02] = "MAC Command",
  [0x03] = "Text Message",
  [0x05] = "Chat-Room Message",
  [0x07] = "CoAP",
  [0x08] = "Node Management Request",
  [0x09] = "Node Management Response",
  [0x0A] = "Meet",
}

-- The protocol column names the application protocol the packet actually
-- carries. CoAP is absent on purpose: the built-in CoAP dissector sets the
-- column itself when the payload is handed to it.
local PROTO_COLUMN = {
  [0x01] = "UMSH-ID",
  [0x02] = "UMSH-MC",
  [0x03] = "UMSH-TC",
  [0x05] = "UMSH-CR",
  [0x08] = "UMSH-NM",
  [0x09] = "UMSH-NM",
  [0x0A] = "UMSH-MEET",
}

-- Which payload types each packet type may carry.
-- docs/protocol-legacy/src/payload-format.md, mirrored from
-- PayloadType::allowed_for in crates/umsh-core/src/packet.rs.
local BCST, UACK, UNIC, UNAR, MCST, GUNI, GUAR = 0, 1, 2, 3, 4, 6, 7
local ALLOWED_IN = {
  [0x00] = {[BCST]=true, [UNIC]=true, [UNAR]=true, [MCST]=true, [GUNI]=true, [GUAR]=true},
  [0x01] = {[BCST]=true, [UNIC]=true, [UNAR]=true, [MCST]=true, [GUNI]=true, [GUAR]=true},
  [0x02] = {[BCST]=true, [UNIC]=true, [UNAR]=true, [MCST]=true, [GUNI]=true, [GUAR]=true},
  [0x03] = {           [UNIC]=true, [UNAR]=true, [MCST]=true, [GUNI]=true, [GUAR]=true},
  [0x05] = {           [UNIC]=true, [UNAR]=true,              [GUNI]=true, [GUAR]=true},
  [0x07] = {           [UNIC]=true, [UNAR]=true, [MCST]=true, [GUNI]=true, [GUAR]=true},
  [0x08] = {           [UNIC]=true, [UNAR]=true,              [GUNI]=true, [GUAR]=true},
  [0x09] = {           [UNIC]=true, [UNAR]=true,              [GUNI]=true, [GUAR]=true},
  [0x0A] = {[BCST]=true, [UNIC]=true, [UNAR]=true},
}
local PKT_TYPE_NAME = {
  [0]="broadcast", [1]="MAC ack", [2]="unicast", [3]="unicast",
  [4]="multicast", [6]="group unicast", [7]="group unicast",
}

-- Holes in the registry, alongside everything from 128 up.
local RESERVED_PAYLOAD_TYPES = {[0x04] = true, [0x06] = true}

-- ──────────────────────────────────────────────────────────────────────────
-- Protocol and fields—registered at load time (Wireshark requires all
-- Protos and their fields to be set up before any dissection begins).
-- ──────────────────────────────────────────────────────────────────────────
local proto = Proto("umsh.app", "UMSH Application Layer")
local f = {}

-- Common
f.type_byte    = ProtoField.uint8  ("umsh.app.type",        "Payload Type",   base.HEX, PAYLOAD_TYPES)
-- Bytes we can name but not decode. A tree item always needs a field of its
-- own: adding a bare TvbRange is rejected as a dissector bug.
f.opaque       = ProtoField.bytes  ("umsh.app.data",        "Payload Data")

-- Node Identity
f.ni_role      = ProtoField.uint8  ("umsh.app.ni.role",     "Role",           base.DEC, {
  [0]="Unspecified", [1]="Repeater", [2]="Chat", [3]="Tracker",
  [4]="Sensor",      [5]="Bridge",  [6]="Chat Room", [7]="Temporary Session",
})
f.ni_caps      = ProtoField.uint8  ("umsh.app.ni.caps",     "Capabilities",   base.HEX)
f.ni_caps_rep  = ProtoField.bool   ("umsh.app.ni.caps.rep", "Repeater",       8, nil, 0x01)
f.ni_caps_mob  = ProtoField.bool   ("umsh.app.ni.caps.mob", "Mobile",         8, nil, 0x02)
f.ni_caps_txt  = ProtoField.bool   ("umsh.app.ni.caps.txt", "Text Messages",  8, nil, 0x04)
f.ni_caps_tel  = ProtoField.bool   ("umsh.app.ni.caps.tel", "Telemetry",      8, nil, 0x08)
f.ni_caps_room = ProtoField.bool   ("umsh.app.ni.caps.rm",  "Chat Room",      8, nil, 0x10)
f.ni_caps_coap = ProtoField.bool   ("umsh.app.ni.caps.coap","CoAP",           8, nil, 0x20)
f.ni_options   = ProtoField.bytes  ("umsh.app.ni.options",  "Identity Options")
f.ni_name      = ProtoField.string ("umsh.app.ni.name",     "Node Name")
f.ni_location  = ProtoField.bytes  ("umsh.app.ni.location", "Node Location")
f.ni_altitude  = ProtoField.int32  ("umsh.app.ni.altitude", "Altitude (m)",   base.DEC)
f.ni_timestamp = ProtoField.uint32 ("umsh.app.ni.timestamp","Unix Timestamp", base.DEC)
f.ni_regions   = ProtoField.string ("umsh.app.ni.regions",  "Supported Region")
f.ni_nonce     = ProtoField.bytes  ("umsh.app.ni.nonce",    "Nonce")
f.ni_unknown   = ProtoField.bytes  ("umsh.app.ni.unk",      "Unknown Option")
f.ni_sig       = ProtoField.bytes  ("umsh.app.ni.sig",      "EdDSA Signature")

-- Meet (docs/protocol-legacy/src/app-meet.md)
local MEET_KINDS = {
  [0]="Hello", [1]="Request", [2]="Accept", [3]="Reveal", [4]="Identity", [5]="End",
}
local MEET_REASONS = {
  [0]="Not now", [1]="Busy", [2]="Different", [3]="Left", [4]="Timed out", [5]="Failed",
}
f.meet_version = ProtoField.uint8  ("umsh.app.meet.version", "Version",       base.DEC)
f.meet_kind    = ProtoField.uint8  ("umsh.app.meet.kind",    "Kind",          base.DEC, MEET_KINDS)
f.meet_model   = ProtoField.uint16 ("umsh.app.meet.model",   "Model",         base.HEX)
f.meet_commit  = ProtoField.bytes  ("umsh.app.meet.commit",  "Commitment")
f.meet_nonce   = ProtoField.bytes  ("umsh.app.meet.nonce",   "Nonce")
f.meet_key     = ProtoField.bytes  ("umsh.app.meet.key",     "Long-Term Key")
f.meet_reason  = ProtoField.uint8  ("umsh.app.meet.reason",  "Reason",        base.DEC, MEET_REASONS)

-- MAC Command
local MAC_COMMANDS = {
  [0]="Unallocated",        [1]="Identity Request",
  [2]="Signal Report Req",  [3]="Signal Report Resp",
  [4]="Echo Request",       [5]="Echo Response",
  [6]="PFS Session Request",[7]="PFS Session Response",
  [8]="End PFS Session",    [9]="No-op",
  [10]="Peer Repeaters Req",[11]="Peer Repeaters Resp",
  [12]="Verify Frame",      [13]="Frame Verified",
  [14]="Route Report Req",  [15]="Route Report",
}
f.mac_cmd_id   = ProtoField.uint8  ("umsh.app.mac.cmd",     "Command",        base.HEX, MAC_COMMANDS)
f.mac_nonce    = ProtoField.bytes  ("umsh.app.mac.nonce",   "Nonce")
f.mac_filt_hint= ProtoField.string ("umsh.app.mac.filter_hint", "Filter: Node Hint Prefix")
f.mac_filt_role= ProtoField.uint8  ("umsh.app.mac.filter_role", "Filter: Node Role", base.DEC)
f.mac_filt_caps= ProtoField.uint8  ("umsh.app.mac.filter_caps", "Filter: Capabilities", base.HEX)
f.mac_unknown  = ProtoField.bytes  ("umsh.app.mac.unk",     "Unknown Option")
f.mac_rssi     = ProtoField.int8   ("umsh.app.mac.rssi",    "RSSI",           base.DEC)
f.mac_snr      = ProtoField.int8   ("umsh.app.mac.snr",     "SNR",            base.DEC)
f.mac_echo     = ProtoField.bytes  ("umsh.app.mac.echo",    "Echo Data")
f.mac_pfs_key  = ProtoField.bytes  ("umsh.app.mac.pfs_key", "Ephemeral Address")
f.mac_duration = ProtoField.uint16 ("umsh.app.mac.dur",     "Session Duration (min)", base.DEC)

-- Peer Repeaters (MAC commands 10 and 11)
f.pr_cursor    = ProtoField.bytes  ("umsh.app.mac.pr.cursor","Cursor")
f.pr_total     = ProtoField.uint8  ("umsh.app.mac.pr.total", "Total Entries",  base.DEC)
f.pr_entry     = ProtoField.bytes  ("umsh.app.mac.pr.entry", "Peer Repeater")
f.pr_hint      = ProtoField.string ("umsh.app.mac.pr.hint",  "Node Hint")
f.pr_name      = ProtoField.string ("umsh.app.mac.pr.name",  "Node Name")
f.pr_rssi      = ProtoField.int16  ("umsh.app.mac.pr.rssi",  "RSSI",           base.DEC)
f.pr_snr       = ProtoField.int8   ("umsh.app.mac.pr.snr",   "SNR",            base.DEC)
f.pr_heard     = ProtoField.uint16 ("umsh.app.mac.pr.heard", "Last Heard (min)", base.DEC)
f.pr_location  = ProtoField.bytes  ("umsh.app.mac.pr.loc",   "Location")
f.pr_regions   = ProtoField.string ("umsh.app.mac.pr.regions","Supported Flood Regions")
f.pr_unknown   = ProtoField.bytes  ("umsh.app.mac.pr.unk",   "Unknown Option")

-- Route Report Request and Route Report (MAC commands 14 and 15)
f.rr_filler    = ProtoField.bytes  ("umsh.app.mac.rr.filler", "Filler")
f.rr_signal    = ProtoField.string ("umsh.app.mac.rr.signal", "Signal")
f.rr_fhops     = ProtoField.uint8  ("umsh.app.mac.rr.fhops",  "Copy FHOPS",     base.HEX)
f.rr_fhops_rem = ProtoField.uint8  ("umsh.app.mac.rr.fhops.rem", "Remaining",   base.DEC, nil, 0xF0)
f.rr_fhops_acc = ProtoField.uint8  ("umsh.app.mac.rr.fhops.acc", "Accumulated", base.DEC, nil, 0x0F)
f.rr_flags     = ProtoField.uint8  ("umsh.app.mac.rr.flags",  "Flags",          base.HEX)
f.rr_flag_h    = ProtoField.bool   ("umsh.app.mac.rr.flags.h", "H: copy carried FHOPS", 8, nil, 0x01)
f.rr_flag_a    = ProtoField.bool   ("umsh.app.mac.rr.flags.a", "A: accepted copy",      8, nil, 0x02)
f.rr_flag_p    = ProtoField.bool   ("umsh.app.mac.rr.flags.p", "P: echo partial",       8, nil, 0x04)
f.rr_flag_rsvd = ProtoField.uint8  ("umsh.app.mac.rr.flags.reserved", "Reserved", base.HEX, nil, 0xF8)
f.rr_echo      = ProtoField.bytes  ("umsh.app.mac.rr.echo",   "Echoed Options")
f.rr_opt       = ProtoField.bytes  ("umsh.app.mac.rr.opt",    "Echoed Option")
f.rr_retry     = ProtoField.uint8  ("umsh.app.mac.rr.retry",  "Echoed Route Retry Count", base.DEC)
f.rr_hint      = ProtoField.string ("umsh.app.mac.rr.hint",   "Repeater Hint")

-- Text Message
f.txt_opts     = ProtoField.bytes  ("umsh.app.txt.opts",    "Message Options")
f.txt_opt_type = ProtoField.uint8  ("umsh.app.txt.type",    "Message Type",   base.DEC, {
  [0]="Basic text", [1]="Status text", [2]="Resend Request",
  [3]="Message Unavailable",
  [32]="User Joined", [33]="User Left", [34]="Admin Message",
})
f.txt_handle   = ProtoField.string ("umsh.app.txt.handle",  "Sender Handle")
f.txt_seq      = ProtoField.bytes  ("umsh.app.txt.seq",     "Message Sequence")
f.txt_regarding= ProtoField.bytes  ("umsh.app.txt.re",      "Regarding")
f.txt_edit     = ProtoField.uint8  ("umsh.app.txt.edit",    "Editing Msg ID", base.DEC)
f.txt_bg_color = ProtoField.bytes  ("umsh.app.txt.bg",      "Background Color")
f.txt_fg_color = ProtoField.bytes  ("umsh.app.txt.fg",      "Text Color")
f.txt_group_resend = ProtoField.none("umsh.app.txt.group_resend", "Group Resend")
f.txt_unknown  = ProtoField.bytes  ("umsh.app.txt.unk",     "Unknown Option")
f.txt_body     = ProtoField.string ("umsh.app.txt.body",    "Message Body")

-- Chat-Room Message
local CHAT_ACTIONS = {
  [0]="Get Room Info", [1]="Room Info", [2]="Login", [3]="Logout",
  [5]="Fetch Messages", [6]="Fetch Users", [7]="Admin Command",
  [8]="Room Update",
}
f.cr_action    = ProtoField.uint8  ("umsh.app.cr.action",   "Action",         base.DEC, CHAT_ACTIONS)
f.cr_opts      = ProtoField.bytes  ("umsh.app.cr.opts",     "Action Options")
f.cr_opt_str   = ProtoField.string ("umsh.app.cr.opt_str",  "Option")
f.cr_opt_uint  = ProtoField.uint32 ("umsh.app.cr.opt_uint", "Option",         base.DEC)
f.cr_opt_bytes = ProtoField.bytes  ("umsh.app.cr.opt_bytes","Option")
f.cr_desc      = ProtoField.string ("umsh.app.cr.desc",     "Room Description")
f.cr_timestamp = ProtoField.uint32 ("umsh.app.cr.timestamp","Timestamp",      base.DEC)
f.cr_max_count = ProtoField.uint8  ("umsh.app.cr.max_count","Max Count",      base.DEC)
f.cr_body      = ProtoField.bytes  ("umsh.app.cr.body",     "Action Body")

-- Node Management (ULCP over UMSH)
f.nm_token     = ProtoField.uint16 ("umsh.app.nm.token",    "Token",          base.HEX)
f.nm_opts      = ProtoField.bytes  ("umsh.app.nm.opts",     "Options")
f.nm_cursor    = ProtoField.bytes  ("umsh.app.nm.cursor",   "Cursor")
f.nm_remaining = ProtoField.uint32 ("umsh.app.nm.remaining","Remaining",      base.DEC)
f.nm_unknown   = ProtoField.bytes  ("umsh.app.nm.unk",      "Unknown Option")
f.nm_frame     = ProtoField.bytes  ("umsh.app.nm.frame",    "Frame")

proto.fields = {
  f.type_byte, f.opaque,
  f.ni_role, f.ni_caps,
  f.ni_caps_rep, f.ni_caps_mob, f.ni_caps_txt, f.ni_caps_tel,
  f.ni_caps_room, f.ni_caps_coap,
  f.ni_options, f.ni_name, f.ni_location, f.ni_altitude,
  f.ni_timestamp, f.ni_regions, f.ni_nonce, f.ni_unknown, f.ni_sig,
  f.mac_cmd_id, f.mac_nonce, f.mac_rssi, f.mac_snr,
  f.mac_echo, f.mac_pfs_key, f.mac_duration,
  f.mac_filt_hint, f.mac_filt_role, f.mac_filt_caps, f.mac_unknown,
  f.pr_cursor, f.pr_total, f.pr_entry, f.pr_hint, f.pr_name,
  f.pr_rssi, f.pr_snr, f.pr_heard, f.pr_location, f.pr_regions,
  f.pr_unknown,
  f.rr_filler, f.rr_signal, f.rr_fhops, f.rr_fhops_rem, f.rr_fhops_acc,
  f.rr_flags, f.rr_flag_h, f.rr_flag_a, f.rr_flag_p, f.rr_flag_rsvd,
  f.rr_echo, f.rr_opt, f.rr_retry, f.rr_hint,
  f.txt_opts, f.txt_opt_type, f.txt_handle, f.txt_seq,
  f.txt_regarding, f.txt_edit, f.txt_bg_color, f.txt_fg_color,
  f.txt_group_resend, f.txt_unknown, f.txt_body,
  f.cr_action, f.cr_opts, f.cr_opt_str, f.cr_opt_uint, f.cr_opt_bytes,
  f.cr_desc, f.cr_timestamp, f.cr_max_count, f.cr_body,
  f.nm_token, f.nm_opts, f.nm_cursor, f.nm_remaining, f.nm_unknown,
  f.nm_frame,
}

-- A solicited Route Report stands in for a MAC ack, and a lost one is
-- recovered as a lost ack is, so asking for an acknowledgment of it is a
-- SHOULD NOT rather than a prohibition: a note, not a violation.
local ef_report_acked = ProtoExpert.new("umsh.app.mac.rr.solicited_ack",
  "Solicited Route Report requests an acknowledgment",
  expert.group.PROTOCOL, expert.severity.NOTE)
proto.experts = {ef_report_acked}

-- ──────────────────────────────────────────────────────────────────────────
-- Helpers: work on raw Lua strings (not Tvb) since this module receives
-- the payload as a Lua string from the decryption path.
-- ──────────────────────────────────────────────────────────────────────────
local function byte_at(s, i)   return s:byte(i) end
local function sub(s, i, j)    return s:sub(i, j) end
local function uint16_be(s, i) return s:byte(i) * 256 + s:byte(i+1) end

-- ──────────────────────────────────────────────────────────────────────────
-- ByteArray builder: assembles a fake Tvb from raw bytes so we can pass
-- TvbRanges to tree:add().  Falls back to adding strings when not in
-- a real Wireshark dissect context.
-- ──────────────────────────────────────────────────────────────────────────
local function make_tvb(raw_str, name)
  -- ByteArray.new(hex_string)—available in all Wireshark Lua versions
  local ba = ByteArray.new(raw_str:gsub(".", function(c)
    return string.format("%02x", c:byte())
  end))
  return ba:tvb(name or "UMSH App Payload")
end

-- ──────────────────────────────────────────────────────────────────────────
-- Node Identity dissector (called with raw payload starting after type byte)
--
-- Wire layout (see docs/protocol-legacy/src/node-identity.md):
--   [ROLE:1] [CAPS:1] [CoAP options...] [0xFF]? [SIG:64]?
--
-- Bits 6-7 of CAPS are reserved and have no field. The 0xFF marker is
-- required when a signature follows, omitted otherwise. Option numbers:
-- 0=Name, 1=Location, 2=Altitude, 3=Timestamp, 4=Supported Regions, 5=Nonce.
-- ──────────────────────────────────────────────────────────────────────────
local ROLE_NAMES = {
  [0]="Unspecified", [1]="Repeater", [2]="Chat", [3]="Tracker",
  [4]="Sensor",      [5]="Bridge",   [6]="Chat Room", [7]="Temporary Session",
}

-- Short capability tags for the Info column, low bit first.
local CAPS_TAGS = {"REP", "MOB", "TXT", "TLM", "CHR", "CoAP"}

local function caps_summary(caps)
  local tags = {}
  for i, tag in ipairs(CAPS_TAGS) do
    if (caps & (1 << (i - 1))) ~= 0 then tags[#tags + 1] = tag end
  end
  return table.concat(tags, ",")
end

local function dissect_node_identity(payload, subtree, tvb, ctx, pinfo)
  local len = #payload
  local off = 1  -- 1-indexed in Lua string
  local role, node_name

  -- Role (1 byte)
  if off > len then return end
  role = byte_at(payload, off)
  subtree:add(f.ni_role, tvb(off - 1, 1), role)
  off = off + 1

  -- Capabilities (1 byte)
  if off > len then return end
  local caps = byte_at(payload, off)
  local caps_tree = subtree:add(f.ni_caps, tvb(off - 1, 1), caps)
  caps_tree:add(f.ni_caps_coap, tvb(off - 1, 1))
  caps_tree:add(f.ni_caps_room, tvb(off - 1, 1))
  caps_tree:add(f.ni_caps_tel,  tvb(off - 1, 1))
  caps_tree:add(f.ni_caps_txt,  tvb(off - 1, 1))
  caps_tree:add(f.ni_caps_mob,  tvb(off - 1, 1))
  caps_tree:add(f.ni_caps_rep,  tvb(off - 1, 1))
  off = off + 1

  -- CoAP options block.
  local opts_module
  pcall(function() opts_module = require("options") end)

  local opts_start = off
  local opts_end = off
  if opts_module and off <= len then
    local scan_ok = pcall(function()
      local total = opts_module.scan_length(payload, off)
      opts_end = off + total  -- first byte after the 0xFF (or end of region)
    end)
    if not scan_ok then opts_end = off end
  end

  -- A block holding nothing but its terminator has no options to show.
  local opts_len = opts_end - opts_start
  local opts_tree
  if opts_len > 1 or (opts_len == 1 and byte_at(payload, opts_start) ~= 0xFF) then
    opts_tree = subtree:add(f.ni_options, tvb(opts_start - 1, opts_len))
    opts_tree:set_text("Identity Options (" .. opts_len .. " bytes)")
  end

  if opts_module and opts_tree and opts_len > 0 then
    pcall(function()
      local raw_pos = 1
      for num, val, consumed in opts_module.decode(payload, opts_start) do
        local v_len   = #val
        local opt_tvb = tvb(opts_start - 1 + raw_pos - 1, consumed)

        if num == 0 then
          node_name = val
          opts_tree:add(f.ni_name, opt_tvb, val)
        elseif num == 1 then
          local item = opts_tree:add(f.ni_location, opt_tvb)
          item:set_text(string.format("Node Location (%d bytes)", v_len))
          -- A location encodes at most 7 bytes of precision; anything
          -- beyond the seventh is ignored on read.
          if v_len > 7 and ctx and ctx.flag then
            ctx.flag(item, opt_tvb,
              string.format("Node location must not encode more than 7 bytes (has %d)", v_len))
          end
        elseif num == 2 then
          if v_len == 0 then
            opts_tree:add(f.ni_altitude, opt_tvb, 0)
          else
            -- Minimal big-endian signed integer (up to 4 bytes)
            local first = byte_at(val, 1)
            local v = 0
            if (first & 0x80) ~= 0 then v = -1 end
            for i = 1, v_len do
              v = ((v * 256) + byte_at(val, i)) & 0xFFFFFFFF
              if v >= 0x80000000 then v = v - 0x100000000 end
            end
            opts_tree:add(f.ni_altitude, opt_tvb, v)
          end
        elseif num == 3 then
          -- Minimal big-endian unsigned integer (up to 4 bytes)
          local v = 0
          for i = 1, v_len do v = v * 256 + byte_at(val, i) end
          opts_tree:add(f.ni_timestamp, opt_tvb, v)
        elseif num == 4 then
          -- Repeated: one region name per option, as UTF-8. The 2-octet
          -- forwarding code is derived from the name, not carried here.
          local item = opts_tree:add(f.ni_regions, opt_tvb, val)
          if v_len < 1 or v_len > 24 then
            if ctx and ctx.flag then
              ctx.flag(item, opt_tvb, string.format(
                "Supported region must be 1 to 24 octets of UTF-8 (is %d)", v_len))
            end
          end
        elseif num == 5 then
          -- Echoed from the Identity Request that solicited this payload.
          opts_tree:add(f.ni_nonce, tvb(opts_start - 1 + raw_pos - 1 + consumed - v_len, v_len))
        else
          opts_tree:add(f.ni_unknown, opt_tvb)
            :set_text(string.format("Unknown Option %d (%d bytes)", num, v_len))
        end
        raw_pos = raw_pos + consumed
      end
    end)
  end

  off = opts_end

  -- Optional EdDSA signature (64 bytes after the options block).
  local signed = (len - off + 1 == 64)
  if signed then
    subtree:add(f.ni_sig, tvb(off - 1, 64))
  end

  -- Summarize the identity in the Info column: who it is, what it says it
  -- does, and whether it stands on its own signature.
  if pinfo then
    local parts = {}
    if node_name and node_name ~= "" then
      parts[#parts + 1] = '"' .. node_name .. '"'
    end
    parts[#parts + 1] = ROLE_NAMES[role] or string.format("Role %d", role or 0)
    local tags = caps_summary(caps)
    if tags ~= "" then parts[#parts + 1] = "[" .. tags .. "]" end
    if signed then parts[#parts + 1] = "signed" end
    pinfo.cols.info:append(" Identity: " .. table.concat(parts, " "))
  end

  -- Not checked here: an advertisement meant for receivers that may not
  -- yet hold the sender's key carries its full key. The frame signature
  -- authenticates an advertisement, and whom it is meant for is not in
  -- the frame.
  --
  -- Not checked here either: "the response MUST NOT carry a FHOPS field". That
  -- rule holds for a response to a request confined to its requester's
  -- neighborhood, and a response frame does not record which kind of
  -- request drew it—the echoed nonce marks it as a response but says
  -- nothing about how the request was addressed or filtered.
end

-- ──────────────────────────────────────────────────────────────────────────
-- Peer Repeaters entry list (MAC command 11, after the response options)
--
-- Each entry is its own CoAP option list terminated by 0xFF; the last one may
-- leave the terminator off. Entry options:
--   0=Node Hint, 1=Node Name, 2=RSSI/SNR, 3=Last Heard, 4=Location,
--   5=Supported Flood Regions.
-- ──────────────────────────────────────────────────────────────────────────

-- A minimal big-endian unsigned integer, as several entry options carry.
local function minimal_uint(val)
  local v = 0
  for i = 1, #val do v = v * 256 + byte_at(val, i) end
  return v
end

-- The reading of a 2-byte region code: an all-letter short code where one
-- decodes, hex otherwise. Mirrors the packet-option rendering in umsh.lua.
local function region_code_label(opts_module, code)
  if opts_module and opts_module.decode_arnce then
    local short
    pcall(function() short = opts_module.decode_arnce(code) end)
    if short and short:match("^%u%u?%u?$") then return short end
  end
  return "0x" .. base58.hex_bytes(code)
end

local function dissect_peer_repeater_entry(opts_module, payload, start, entry_len,
                                           subtree, tvb, ctx)
  local entry_tree = subtree:add(f.pr_entry, tvb(start - 1, entry_len))
  local label
  pcall(function()
    local pos = 1
    for num, val, consumed in opts_module.decode(payload, start) do
      local v_len   = #val
      local opt_tvb = tvb(start - 1 + pos - 1, consumed)
      local val_tvb = tvb(start - 1 + pos - 1 + consumed - v_len, v_len)

      if num == 0 then
        -- Two bytes when the answering node knows this neighbor only from a
        -- route, three when an identity named it.
        local shown
        if v_len == 2 then
          shown = base58.repeater_hint_full(val) .. " (repeater hint)"
        elseif v_len == 3 then
          shown = base58.node_hint_full(val)
        else
          shown = base58.hex_bytes(val)
        end
        entry_tree:add(f.pr_hint, opt_tvb, shown)
        label = label or shown
        if v_len ~= 2 and v_len ~= 3 and ctx and ctx.flag then
          ctx.flag(entry_tree, opt_tvb, string.format(
            "Peer repeater node hint must be 2 or 3 bytes (is %d)", v_len))
        end
      elseif num == 1 then
        entry_tree:add(f.pr_name, opt_tvb, val)
        label = val
        if v_len > 24 and ctx and ctx.flag then
          ctx.flag(entry_tree, opt_tvb, string.format(
            "Peer repeater node name must not exceed 24 octets (is %d)", v_len))
        end
      elseif num == 2 then
        local val_off = start - 1 + pos - 1 + consumed - v_len
        if v_len >= 2 then
          -- RSSI is unsigned negative dBm; SNR is signed quarter-decibel
          -- steps, so a whole decibel is four of them.
          local rssi_raw = byte_at(val, 1)
          local snr_raw  = byte_at(val, 2)
          local steps    = (snr_raw >= 128) and (snr_raw - 256) or snr_raw
          entry_tree:add(f.pr_rssi, tvb(val_off, 1), -rssi_raw):set_text(
            string.format("RSSI: -%d dBm", rssi_raw))
          entry_tree:add(f.pr_snr, tvb(val_off + 1, 1), steps):set_text(
            string.format("SNR: %.2f dB", steps / 4))
        end
        if v_len ~= 2 and ctx and ctx.flag then
          ctx.flag(entry_tree, opt_tvb, string.format(
            "Peer repeater RSSI/SNR must be 2 bytes (is %d)", v_len))
        end
      elseif num == 3 then
        if v_len >= 1 and v_len <= 2 then
          entry_tree:add(f.pr_heard, opt_tvb, minimal_uint(val))
        elseif ctx and ctx.flag then
          ctx.flag(entry_tree, opt_tvb, string.format(
            "Peer repeater last heard must be 1 or 2 bytes (is %d)", v_len))
        end
      elseif num == 4 then
        local item = entry_tree:add(f.pr_location, val_tvb)
        item:set_text(string.format("Location (%d bytes)", v_len))
        if (v_len < 1 or v_len > 7) and ctx and ctx.flag then
          ctx.flag(item, opt_tvb, string.format(
            "Peer repeater location must be 1 to 7 bytes (is %d)", v_len))
        end
      elseif num == 5 then
        local codes = {}
        for i = 1, v_len - 1, 2 do
          codes[#codes + 1] = region_code_label(opts_module, sub(val, i, i + 1))
        end
        entry_tree:add(f.pr_regions, opt_tvb, table.concat(codes, ", "))
        if v_len % 2 ~= 0 and ctx and ctx.flag then
          ctx.flag(entry_tree, opt_tvb, string.format(
            "Supported flood regions must be a whole number of 2-byte codes (is %d)", v_len))
        end
      else
        entry_tree:add(f.pr_unknown, opt_tvb):set_text(
          string.format("Unknown Option %d (%d bytes)", num, v_len))
      end
      pos = pos + consumed
    end
  end)
  entry_tree:set_text("Peer Repeater" .. (label and (": " .. label) or ""))
end

-- ──────────────────────────────────────────────────────────────────────────
-- Route Report echoed options (MAC command 15, after the fixed fields)
--
-- An options block holding the reported copy's dynamic options, in received
-- order and under their Packet Options numbers (not numbers local to the
-- command), with repeats as delta 0. It is the last field, so it has no end
-- marker.
--
-- describe_echoed_option is pure: it reads only the option number and value
-- and returns a summary line, plus child lines located by their offset into
-- the value. The packet-header walk in umsh.lua is deliberately not reused:
-- it records the header's routing state for the rest of the dissection,
-- which an echo of somebody else's copy must not overwrite.
-- ──────────────────────────────────────────────────────────────────────────

local function echoed_route_path(hints, arrow)
  if #hints == 0 then return "—" end
  local out = {}
  for i, hint in ipairs(hints) do
    out[i] = base58.repeater_hint(hint) or base58.hex_bytes(hint)
  end
  return table.concat(out, arrow)
end

-- A hop record's two signal bytes: unsigned negative dBm, then signed
-- quarter-dB SNR. Zero for both marks a hop that was not measured: a copy
-- taken off a shared medium or a point-to-point link.
local function hop_signal_text(rssi, snr)
  if rssi == 0 and snr == 0 then return nil end
  return string.format("-%d dBm, %.2f dB SNR", rssi, snr / 4)
end

local function plural(n, word)
  return string.format("%d %s%s", n, word, n == 1 and "" or "s")
end

-- Returns the summary line, a list of {offset, len, text} children within
-- the value, and for a Route Retry its count.
local function describe_echoed_option(opts_module, num, val)
  local n = #val
  local children = {}

  if num == opts_module.OPT_TRACE then
    local trace = opts_module.parse_trace(val)
    if not trace then
      return string.format("Trace: malformed (%s)", plural(n, "byte")), children
    end
    local hints = {}
    for i, entry in ipairs(trace.entries) do
      hints[i] = entry.hint
      local text = string.format("Repeater %d: %s", i, base58.repeater_hint_full(entry.hint))
      local len = 2
      if entry.rssi then
        local signal = hop_signal_text(entry.rssi, entry.snr)
        text = text .. (signal and (", heard " .. signal) or ", hop not measured")
        len = 4
      end
      children[#children + 1] = {offset = entry.offset, len = len, text = text}
    end
    local label, noun = "Trace", "repeater"
    if trace.form == opts_module.TRACE_HINTS_ONLY then
      label = "Trace (hints only)"
    elseif trace.form == opts_module.TRACE_TRUNCATED then
      label, noun = "Trace (truncated)", "most recent repeater"
    end
    local note = #hints > 0 and (" (" .. plural(#hints, noun) .. ")") or ""
    return label .. ": " .. echoed_route_path(hints, " ← ") .. note, children

  elseif num == opts_module.OPT_SOURCE_ROUTE then
    local hints = {}
    for i = 1, n // 2 do
      local hint = val:sub(i * 2 - 1, i * 2)
      hints[i] = hint
      children[i] = {offset = (i - 1) * 2, len = 2, text = string.format(
        "Repeater %d: %s", i, base58.repeater_hint_full(hint))}
    end
    local notes = {}
    if #hints > 0 then notes[#notes + 1] = plural(#hints, "repeater") end
    if n % 2 == 1 then notes[#notes + 1] = "1 trailing byte" end
    return "Source Route: " .. echoed_route_path(hints, " → ") ..
           (#notes > 0 and (" (" .. table.concat(notes, ", ") .. ")") or ""), children

  elseif num == opts_module.OPT_ROUTE_RETRY then
    local count, canonical = opts_module.route_retry_count(val)
    local text = string.format("Route Retry: count %d", count)
    if not canonical then
      text = text .. string.format(" (value 0x%s read as %d)", base58.hex_bytes(val), count)
    end
    return text, children, count

  elseif num == opts_module.OPT_REGION then
    -- A region list or an intent, shown as the copy carried it: a receiver
    -- of the copy read only its first Region option, but the echo keeps
    -- every one.
    if n == 1 then
      return string.format("Region: intent 0x%02X (unconfined)", val:byte(1)), children
    end
    if n == 0 or n % 2 == 1 then
      return string.format("Region: malformed (%s)", plural(n, "byte")), children
    end
    local labels = {}
    for i = 1, n // 2 do
      labels[i] = region_code_label(opts_module, val:sub(i * 2 - 1, i * 2))
      children[i] = {offset = (i - 1) * 2, len = 2,
                     text = string.format("Region %d: %s", i, labels[i])}
    end
    return "Region: " .. table.concat(labels, ", "), children

  elseif num == opts_module.OPT_STATION_CALLSIGN then
    return "Station Callsign: " .. opts_module.decode_arnce(val), children
  end

  local name = opts_module.KNOWN_OPTION_NAMES[num]
  if name and name ~= "Unassigned" then
    return string.format("%s (%s)", name, plural(n, "byte")), children
  end
  return string.format("Option %d (%s)", num, plural(n, "byte")), children
end

-- Walks the echo from `start` (1-indexed in payload) to the end, adding one
-- item per option. Returns {count, retry, malformed}.
local function dissect_echoed_options(opts_module, payload, start, subtree, tvb, ctx)
  local result = {count = 0}
  local echo_len = #payload - start + 1
  if echo_len <= 0 then return result end

  local echo_tree = subtree:add(f.rr_echo, tvb(start - 1, echo_len))
  local non_dynamic = {}
  local pos = start
  local ok, err = pcall(function()
    for num, val, consumed in opts_module.decode(payload, start) do
      local opt_off = pos - 1
      local val_off = opt_off + consumed - #val
      local text, children, retry = describe_echoed_option(opts_module, num, val)
      -- An echoed Route Retry carries its count as a value of its own, so
      -- a filter can pick out reports on a given attempt.
      local item
      if retry then
        item = echo_tree:add(f.rr_retry, tvb(opt_off, consumed), retry)
        result.retry = result.retry or retry
      else
        item = echo_tree:add(f.rr_opt, tvb(opt_off, consumed))
      end
      item:set_text(text)
      for _, child in ipairs(children) do
        item:add(f.rr_hint, tvb(val_off + child.offset, child.len), ""):set_text(child.text)
      end
      if opts_module.is_static(num) then
        non_dynamic[#non_dynamic + 1] = {num = num, tvbr = tvb(opt_off, consumed)}
      end
      result.count = result.count + 1
      pos = pos + consumed
    end
  end)

  local note = plural(result.count, "option")
  if not ok then
    result.malformed = true
    note = note .. ", malformed"
    if ctx and ctx.flag then
      ctx.flag(echo_tree, tvb(pos - 1, #payload - pos + 1),
        "Route Report echoed options are malformed: " .. tostring(err))
    end
  elseif pos <= #payload then
    -- The iterator stops at an end marker, which an echo has no use for:
    -- it is the last field.
    result.malformed = true
    note = note .. ", end marker"
    if ctx and ctx.flag then
      ctx.flag(echo_tree, tvb(pos - 1, #payload - pos + 1),
        "Route Report echoed options must not carry an end marker")
    end
  end
  echo_tree:set_text(string.format("Echoed Options (%s, %s)", plural(echo_len, "byte"), note))

  -- Only dynamic options are echoed: the static ones are as the reporter's
  -- peer sent them, and say nothing about the way the copy came.
  if ctx and ctx.flag then
    for _, opt in ipairs(non_dynamic) do
      local name = opts_module.KNOWN_OPTION_NAMES[opt.num]
      ctx.flag(echo_tree, opt.tvbr, string.format(
        "Route Report echoes %s, which is not a dynamic option",
        (name and name ~= "Unassigned") and name or ("option " .. opt.num)))
    end
  end
  return result
end

-- ──────────────────────────────────────────────────────────────────────────
-- MAC Command dissector
-- ──────────────────────────────────────────────────────────────────────────
local function dissect_mac_command(payload, subtree, tvb, ctx, pinfo)
  local len = #payload
  if len < 1 then return end

  local cmd = byte_at(payload, 1)
  subtree:add(f.mac_cmd_id, tvb(0, 1), cmd)
  local rest = len - 1

  local cmd_name = MAC_COMMANDS[cmd] or string.format("Unknown (0x%02X)", cmd)
  -- Detail worth a place on the summary line, filled in per command below.
  local detail

  -- A MAC command is addressed to one node. Only a command whose definition
  -- provides rules for multicast or broadcast use may arrive that way, and the
  -- Identity Request is the only one that does; a receiver drops the rest.
  if ctx and ctx.flag and (ctx.pkt_type == 0 or ctx.pkt_type == 4) and cmd ~= 1 then
    ctx.flag(subtree, tvb(0, 1), string.format(
      "%s must not be carried in a %s—only the Identity Request defines rules for that",
      MAC_COMMANDS[cmd] or string.format("MAC command %d", cmd),
      PKT_TYPE_NAME[ctx.pkt_type] or "?"))
  end

  if cmd == 1 then
    -- Identity Request: CoAP-encoded filter options select who answers.
    local opts_module
    pcall(function() opts_module = require("options") end)

    local n_filters = 0
    local n_hint_filters = 0
    if opts_module and rest > 0 then
      pcall(function()
        local pos = 1  -- offset within the option block, 1-indexed
        for num, val, consumed in opts_module.decode(payload, 2) do
          local v_len   = #val
          local opt_tvb = tvb(pos, consumed)
          -- The value sits at the tail of the option, after the header and
          -- any extension bytes; a pure-value field should cover only that.
          local val_tvb = tvb(pos + consumed - v_len, v_len)
          if num == 1 then
            subtree:add(f.mac_nonce, val_tvb)
          elseif num == 3 then
            n_filters = n_filters + 1
            n_hint_filters = n_hint_filters + 1
            -- The filter matches a leading part of the node hint, so the
            -- value may be shorter than one: two bytes is a repeater hint,
            -- which is all a route reveals about the repeaters it names.
            local shown
            if v_len == 2 then
              shown = base58.repeater_hint_full(val) .. " (repeater hint)"
            elseif v_len == 3 then
              shown = base58.node_hint_full(val)
            else
              shown = base58.hex_bytes(val)
            end
            subtree:add(f.mac_filt_hint, opt_tvb, shown)
            if v_len < 1 or v_len > 3 then
              if ctx and ctx.flag then
                ctx.flag(subtree, opt_tvb, string.format(
                  "FILTER_NODE_HINT must be 1 to 3 bytes (is %d)", v_len))
              end
            end
          elseif num == 5 then
            n_filters = n_filters + 1
            if v_len >= 1 then subtree:add(f.mac_filt_role, opt_tvb, byte_at(val, 1)) end
          elseif num == 7 then
            n_filters = n_filters + 1
            if v_len >= 1 then subtree:add(f.mac_filt_caps, opt_tvb, byte_at(val, 1)) end
          else
            subtree:add(f.mac_unknown, opt_tvb):set_text(
              string.format("Unknown Option %d (%d bytes)", num, v_len))
          end
          pos = pos + consumed
        end
      end)
    end

    if n_filters > 0 then
      detail = string.format("%d filter%s", n_filters, n_filters == 1 and "" or "s")
    end

    if ctx and ctx.flag and (ctx.pkt_type == 0 or ctx.pkt_type == 4) then
      -- A request that is not aimed at one node reaches everyone it
      -- touches, so a flooded one has to narrow the field.
      if n_filters == 0 then
        ctx.flag(subtree, tvb(0, 1),
          "Broadcast or multicast Identity Request must carry at least one filter option")
      end
      -- The hop limit is confined for a request that selects by role or
      -- capability, since every node it reaches may answer, and for one
      -- naming several nodes by hint, one reply per filter. One naming a
      -- single node by hint draws a single reply however far it travels—a
      -- few at most, where the hint is partial—so its hop count is its own
      -- business.
      if n_hint_filters ~= 1 and ctx.fhops ~= nil and ctx.fhops ~= 0 then
        ctx.flag(subtree, tvb(0, 1), string.format(
          "Identity Request without exactly one node-hint filter must have FHOPS absent or 0x00 (is 0x%02X)",
          ctx.fhops))
      end
    end

  elseif cmd == 2 then
    -- Signal Report Request: no payload
    subtree:set_text("MAC Command: Signal Report Request")

  elseif cmd == 3 then
    -- Signal Report Response: RSSI (u8 as negative dBm) + SNR (s8,
    -- quarter-dB steps)
    if rest >= 2 then
      local rssi_raw = byte_at(payload, 2)
      local snr_raw  = byte_at(payload, 3)
      local snr      = (snr_raw >= 128) and (snr_raw - 256) or snr_raw
      -- RSSI stored as unsigned negative dBm: display as negative
      subtree:add(f.mac_rssi, tvb(1, 1)):set_text(
        "RSSI: -" .. rssi_raw .. " dBm")
      subtree:add(f.mac_snr, tvb(2, 1), snr):set_text(
        string.format("SNR: %.2f dB", snr / 4))
      detail = string.format("RSSI -%d dBm, SNR %.2f dB", rssi_raw, snr / 4)
    end

  elseif cmd == 4 or cmd == 5 then
    -- Echo Request / Response
    if rest > 0 then
      subtree:add(f.mac_echo, tvb(1, rest))
      detail = string.format("%d byte%s", rest, rest == 1 and "" or "s")
    end

  elseif cmd == 12 or cmd == 13 then
    -- Verify Frame / Frame Verified (security.md, Counter Resynchronization):
    -- a 4-byte nonce. The Verify Frame names the frame it asks about in an
    -- Ack MIC option; the Frame Verified must ask to be acknowledged, since
    -- its acknowledgment is the verified frame's too.
    if rest >= 4 then
      subtree:add(f.mac_nonce, tvb(1, 4))
      detail = string.format("nonce 0x%02X%02X%02X%02X",
        byte_at(payload, 2), byte_at(payload, 3),
        byte_at(payload, 4), byte_at(payload, 5))
    elseif ctx and ctx.flag then
      ctx.flag(subtree, tvb(0, len), string.format(
        "%s needs a 4-byte nonce, got %d byte%s",
        cmd_name, rest, rest == 1 and "" or "s"))
    end
    if cmd == 12 and ctx and ctx.flag and ctx.ack_mic == nil then
      ctx.flag(subtree, tvb(0, 1),
        "Verify Frame must carry an Ack MIC option naming the frame to verify")
    end
    if cmd == 13 and ctx and ctx.flag and (ctx.pkt_type == 2 or ctx.pkt_type == 6) then
      ctx.flag(subtree, tvb(0, 1),
        "Frame Verified must request an acknowledgment")
    end

  elseif cmd == 6 or cmd == 7 then
    -- PFS Session Request / Response
    if rest >= 32 then
      subtree:add(f.mac_pfs_key, tvb(1, 32))
    end
    if rest >= 34 then
      local minutes = uint16_be(payload, 34)
      subtree:add(f.mac_duration, tvb(33, 2), minutes)
      detail = (minutes == 0) and "no expiry"
                              or string.format("%d min", minutes)
    end

  elseif cmd == 8 then
    -- End PFS Session: no payload
    subtree:set_text("MAC Command: End PFS Session")

  elseif cmd == 9 then
    -- No-op: no payload. Sent to draw a MAC ack and nothing else.
    subtree:set_text("MAC Command: No-op")

  elseif cmd == 10 or cmd == 11 then
    -- Peer Repeaters Request / Response. Both open with a CoAP option block;
    -- the response follows its terminator with a list of entries.
    local opts_module
    pcall(function() opts_module = require("options") end)

    local nonce, cursor, total
    local opts_end = 2
    if opts_module and rest > 0 then
      local scan_ok = pcall(function()
        opts_end = 2 + opts_module.scan_length(payload, 2)
      end)
      if not scan_ok then opts_end = 2 end
      pcall(function()
        local pos = 1
        for num, val, consumed in opts_module.decode(payload, 2) do
          local v_len   = #val
          local opt_tvb = tvb(pos, consumed)
          local val_tvb = tvb(pos + consumed - v_len, v_len)
          if num == 0 then
            nonce = minimal_uint(val)
            subtree:add(f.mac_nonce, val_tvb)
          elseif num == 1 then
            cursor = val
            subtree:add(f.pr_cursor, val_tvb)
          elseif num == 2 and cmd == 11 then
            if v_len == 1 then
              total = minimal_uint(val)
              subtree:add(f.pr_total, opt_tvb, total)
            elseif ctx and ctx.flag then
              ctx.flag(subtree, opt_tvb, string.format(
                "Peer repeaters total must be 1 byte (is %d)", v_len))
            end
          else
            subtree:add(f.mac_unknown, opt_tvb):set_text(
              string.format("Unknown Option %d (%d bytes)", num, v_len))
          end
          pos = pos + consumed
        end
      end)
    end

    local entries = 0
    if cmd == 11 and opts_module then
      -- Each entry is its own option list, so the walk is by scan length
      -- rather than by any count in the header. A final entry may leave its
      -- terminator off, in which case the scan runs to the end of the frame.
      local pos = opts_end
      while pos <= len do
        local entry_len
        local scan_ok = pcall(function()
          entry_len = opts_module.scan_length(payload, pos)
        end)
        if not scan_ok or not entry_len or entry_len < 1 then break end
        dissect_peer_repeater_entry(opts_module, payload, pos, entry_len,
                                    subtree, tvb, ctx)
        entries = entries + 1
        pos = pos + entry_len
      end
    end

    local parts = {}
    if nonce then parts[#parts + 1] = string.format("nonce 0x%04X", nonce) end
    if cmd == 11 then
      parts[#parts + 1] = total
        and string.format("%d of %d entries", entries, total)
        or string.format("%d entries", entries)
    end
    -- On a request the cursor says where to resume; on a response it says
    -- there is somewhere left to resume from.
    if cursor then
      parts[#parts + 1] = (cmd == 10) and "resuming" or "more follow"
    end
    if #parts > 0 then detail = table.concat(parts, ", ") end

  elseif cmd == 14 then
    -- Route Report Request: no fields. Anything after the command byte is
    -- filler, as for a No-op, and a receiver ignores it.
    if rest > 0 then
      subtree:add(f.rr_filler, tvb(1, rest))
      detail = plural(rest, "filler byte")
    end

  elseif cmd == 15 then
    -- Route Report: RSSI ‖ SNR ‖ FHOPS ‖ FLAGS ‖ echoed options. A report
    -- carrying an Ack MIC option answers the Request that option names and
    -- stands in for its MAC ack; one without is unsolicited and names no
    -- packet.
    local solicited = ctx ~= nil and ctx.ack_mic ~= nil
    local parts = {solicited and "solicited" or "unsolicited"}

    if rest < 4 then
      if ctx and ctx.flag then
        ctx.flag(subtree, tvb(0, len), string.format(
          "Route Report needs RSSI, SNR, FHOPS, and FLAGS (4 bytes), got %s",
          plural(rest, "byte")))
      end
    else
      local rssi    = byte_at(payload, 2)
      local snr_raw = byte_at(payload, 3)
      local snr     = (snr_raw >= 128) and (snr_raw - 256) or snr_raw
      local fhops   = byte_at(payload, 4)
      local flags   = byte_at(payload, 5)
      local has_h   = (flags & 0x01) ~= 0
      local has_a   = (flags & 0x02) ~= 0
      local has_p   = (flags & 0x04) ~= 0

      local signal = hop_signal_text(rssi, snr)
      if signal then
        subtree:add(f.mac_rssi, tvb(1, 1)):set_text("RSSI: -" .. rssi .. " dBm")
        subtree:add(f.mac_snr, tvb(2, 1), snr):set_text(
          string.format("SNR: %.2f dB", snr / 4))
      else
        subtree:add(f.rr_signal, tvb(1, 2), "not measured"):set_text(
          "Signal: not measured (shared medium or point-to-point link)")
      end

      local fh_item = subtree:add(f.rr_fhops, tvb(3, 1))
      if has_h then
        local rem, acc = (fhops >> 4) & 0x0F, fhops & 0x0F
        fh_item:set_text(string.format("Copy FHOPS: %d of %d", acc, rem + acc))
        fh_item:add(f.rr_fhops_rem, tvb(3, 1))
        fh_item:add(f.rr_fhops_acc, tvb(3, 1))
      else
        fh_item:set_text(string.format("Copy FHOPS: none (0x%02X)", fhops))
        if fhops ~= 0 and ctx and ctx.flag then
          ctx.flag(subtree, tvb(3, 1), string.format(
            "Route Report FHOPS must be 0x00 when H is clear (is 0x%02X)", fhops))
        end
      end

      local tags = {}
      if has_h then tags[#tags + 1] = "H" end
      if has_a then tags[#tags + 1] = "A" end
      if has_p then tags[#tags + 1] = "P" end
      local fl_item = subtree:add(f.rr_flags, tvb(4, 1))
      fl_item:set_text(string.format("Flags: 0x%02X%s", flags,
        #tags > 0 and (" (" .. table.concat(tags, ", ") .. ")") or ""))
      fl_item:add(f.rr_flag_h, tvb(4, 1))
      fl_item:add(f.rr_flag_a, tvb(4, 1))
      fl_item:add(f.rr_flag_p, tvb(4, 1))
      if (flags & 0xF8) ~= 0 then
        fl_item:add(f.rr_flag_rsvd, tvb(4, 1))
        if ctx and ctx.flag then
          ctx.flag(fl_item, tvb(4, 1), string.format(
            "Route Report FLAGS bits 3–7 are reserved and must be zero (is 0x%02X)", flags))
        end
      end

      local echo = {count = 0}
      local opts_module
      pcall(function() opts_module = require("options") end)
      if opts_module then
        echo = dissect_echoed_options(opts_module, payload, 6, subtree, tvb, ctx)
      elseif rest > 4 then
        subtree:add(f.rr_echo, tvb(5, rest - 4))
      end

      parts[#parts + 1] = has_a and "accepted copy" or "duplicate"
      parts[#parts + 1] = signal or "hop not measured"
      if echo.retry then parts[#parts + 1] = "retry " .. echo.retry end
      if has_p then parts[#parts + 1] = "partial echo" end
    end

    -- A solicited report stands in for a MAC ack; a lost one is recovered as
    -- a lost ack is. An unsolicited one may ask to be acknowledged.
    if solicited and ctx and (ctx.pkt_type == UNAR or ctx.pkt_type == GUAR) then
      subtree:add_proto_expert_info(ef_report_acked,
        "A solicited Route Report should not request an acknowledgment")
    end

    detail = table.concat(parts, ", ")
  end

  -- Name the command on the summary line. Which command it is is the whole
  -- content of most of these payloads, so it belongs where it can be read
  -- without opening the frame.
  if pinfo then
    pinfo.cols.info:append(" MAC Command: " .. cmd_name ..
                           (detail and (" (" .. detail .. ")") or ""))
  end
end

-- ──────────────────────────────────────────────────────────────────────────
-- Text Message dissector
-- Text option numbers (separate namespace from MAC options):
--   0=Message Type, 1=Sender Handle, 2=Message Sequence, 3=Sequence Reset,
--   4=Regarding, 5=Editing, 6=Background Color, 7=Text Color,
--   8=Group Resend
-- ──────────────────────────────────────────────────────────────────────────
local TXT_OPT_NAMES = {
  [0]="Message Type", [1]="Sender Handle", [2]="Message Sequence",
  [3]="Sequence Reset", [4]="Regarding", [5]="Editing",
  [6]="Background Color", [7]="Text Color", [8]="Group Resend",
}

-- The Public group's key is known to all, so a group unicast in it
-- conceals nothing; the only payload it may carry is a group resend
-- request, which needs the group envelope to name the archive it asks for.
local function is_public_group_unicast(ctx)
  return ctx and ctx.flag and ctx.group and ctx.group.builtin == "public" and
         (ctx.pkt_type == 6 or ctx.pkt_type == 7)
end

local function flag_public_group_unicast(ctx, subtree, tvbr)
  ctx.flag(subtree, tvbr,
    "Group unicast in the Public group may carry only a group resend request")
end

local function dissect_text_message(payload, subtree, tvb, pinfo, ctx)
  local len  = #payload
  if len < 1 then return end

  -- What the well-known groups require of a chat message. Both rules are
  -- about what a conformant interface will show, so a frame flagged here is
  -- one that no receiver is going to display.
  local caveat = ctx and ctx.mic_verified and "" or " (group identified by hint only)"
  if ctx and ctx.flag and ctx.group and ctx.group.builtin and
     ctx.full_src == false then
    ctx.flag(subtree, tvb(0, math.min(1, len)), string.format(
      "Chat in the %s group without the full source key (S=1) must not be displayed%s",
      ctx.group.builtin == "emergency" and "emergency" or "Public", caveat))
  end
  -- Every multicast carrying text in the emergency group is signed (D).
  -- Whether the signature verifies is beyond the dissector, which has no
  -- Ed25519, so only its absence is flagged.
  if ctx and ctx.flag and ctx.group and ctx.group.builtin == "emergency" and
     ctx.pkt_type == 4 and not ctx.signed then
    ctx.flag(subtree, tvb(0, math.min(1, len)),
      "Chat in the emergency group without a frame signature (D) must not be displayed"
        .. caveat)
  end

  -- Parse CoAP-style options (same codec, separate namespace)
  -- We need the options module; load it lazily.
  local opts_module
  pcall(function() opts_module = require("options") end)

  local off = 1  -- 1-indexed

  -- Scan to find the 0xFF terminator that ends the options block
  local opts_end = off
  if opts_module then
    local scan_ok = pcall(function()
      local total = opts_module.scan_length(payload, off)
      opts_end = off + total  -- first byte after 0xFF
    end)
    if not scan_ok then opts_end = off end  -- no valid options; treat as bare body
  else
    -- Fallback: scan manually for 0xFF
    local p = off
    while p <= len and byte_at(payload, p) ~= 0xFF do p = p + 1 end
    if p <= len then opts_end = p + 1 else opts_end = off end
  end

  -- Show options subtree if there are any options; a lone 0xFF is not one.
  local opts_len = opts_end - off
  local opts_tree
  if opts_len > 1 or (opts_len == 1 and byte_at(payload, off) ~= 0xFF) then
    opts_tree = subtree:add(f.txt_opts, tvb(off - 1, opts_len))
    opts_tree:set_text("Message Options (" .. opts_len .. " bytes)")
  end

  -- Decode individual options
  local msg_type, group_resend = 0, false
  if opts_module and opts_tree and opts_len > 0 then
    pcall(function()
      local raw_pos = 1
      for num, val, consumed in opts_module.decode(payload, off) do
        local v_len   = #val
        local opt_tvb = tvb(off - 1 + raw_pos - 1, consumed)

        if num == 0 then
          msg_type = (v_len >= 1) and byte_at(val, 1) or 0
          opts_tree:add(f.txt_opt_type, opt_tvb, msg_type)
        elseif num == 1 then
          opts_tree:add(f.txt_handle, opt_tvb, val)
        elseif num == 2 then
          opts_tree:add(f.txt_seq, opt_tvb)
            :set_text("Message Sequence: " .. (v_len > 0 and
              string.format("id=%d", byte_at(val, 1)) ..
              (v_len >= 3 and string.format(" frag=%d/%d", byte_at(val,2)+1, byte_at(val,3)) or "")
              or "(empty)"))
        elseif num == 3 then
          opts_tree:add(f.txt_seq, opt_tvb):set_text("Sequence Reset")
        elseif num == 4 then
          opts_tree:add(f.txt_regarding, opt_tvb)
        elseif num == 5 then
          if v_len >= 1 then opts_tree:add(f.txt_edit, opt_tvb, byte_at(val, 1)) end
        elseif num == 6 then
          opts_tree:add(f.txt_bg_color, opt_tvb)
        elseif num == 7 then
          opts_tree:add(f.txt_fg_color, opt_tvb)
        elseif num == 8 then
          group_resend = (v_len == 0)
          opts_tree:add(f.txt_group_resend, opt_tvb)
        else
          opts_tree:add(f.txt_unknown, opt_tvb)
            :set_text(string.format("Unknown Option %d (%d bytes)", num, v_len))
        end
        raw_pos = raw_pos + consumed
      end
    end)
  end

  -- Group unicast in the Public group carries only group repair.
  if is_public_group_unicast(ctx) and not (msg_type == 2 and group_resend) then
    flag_public_group_unicast(ctx, subtree, tvb(0, math.min(1, len)))
  end

  -- Message body (UTF-8 text after 0xFF terminator)
  if opts_end <= len then
    local body_len = len - opts_end + 1
    local body = sub(payload, opts_end, len)
    subtree:add(f.txt_body, tvb(opts_end - 1, body_len), body)
    -- Update info column
    if pinfo then
      local display = body:sub(1, 60)
      if #body > 60 then display = display .. "…" end
      pinfo.cols.info:append(" \"" .. display .. "\"")
    end
  end
end

-- ──────────────────────────────────────────────────────────────────────────
-- Chat-Room Message dissector
--
-- Wire layout (docs/protocol-legacy/src/app-chat-rooms.md):
--   [ACTION:1] [action-specific body]
-- Most actions carry a CoAP-option-encoded body in their own namespace.
-- ──────────────────────────────────────────────────────────────────────────

-- Option names per action, keyed by action number.
local CR_OPT_NAMES = {
  [1] = {[0]="Room Name", [1]="Owner Information", [2]="Administrator",
         [3]="Active User Count", [4]="Max User Count", [5]="Message Queue Depth",
         [6]="Most Recent Message Timestamp", [7]="Oldest Retrievable Message Timestamp"},
  [2] = {[0]="Handle", [1]="Last Message Timestamp", [2]="Session Timeout",
         [3]="Password"},
}
-- Options whose value reads as a string rather than a number.
local CR_OPT_STRING = {
  [1] = {[0]=true, [1]=true},
  [2] = {[0]=true},
}

local function dissect_chat_options(payload, start, subtree, tvb, action)
  local opts_module
  pcall(function() opts_module = require("options") end)
  if not opts_module then return start end

  local opts_end = start
  local scan_ok = pcall(function()
    opts_end = start + opts_module.scan_length(payload, start)
  end)
  if not scan_ok then return start end

  local opts_len = opts_end - start
  if opts_len < 1 or (opts_len == 1 and byte_at(payload, start) == 0xFF) then
    return opts_end
  end

  local opts_tree = subtree:add(f.cr_opts, tvb(start - 1, opts_len))
  opts_tree:set_text("Action Options (" .. opts_len .. " bytes)")

  local names   = CR_OPT_NAMES[action] or {}
  local strings = CR_OPT_STRING[action] or {}
  pcall(function()
    local pos = 1
    for num, val, consumed in opts_module.decode(payload, start) do
      local v_len   = #val
      local opt_tvb = tvb(start - 1 + pos - 1, consumed)
      local name    = names[num] or string.format("Option %d", num)

      if strings[num] then
        opts_tree:add(f.cr_opt_str, opt_tvb, val):set_text(name .. ": " .. val)
      elseif v_len >= 1 and v_len <= 4 then
        local v = 0
        for i = 1, v_len do v = v * 256 + byte_at(val, i) end
        opts_tree:add(f.cr_opt_uint, opt_tvb, v):set_text(
          string.format("%s: %d", name, v))
      else
        opts_tree:add(f.cr_opt_bytes, opt_tvb):set_text(
          string.format("%s (%d bytes)", name, v_len))
      end
      pos = pos + consumed
    end
  end)

  return opts_end
end

local function dissect_chat_room(payload, subtree, tvb, pinfo)
  local len = #payload
  if len < 1 then return end

  local action = byte_at(payload, 1)
  subtree:add(f.cr_action, tvb(0, 1), action)
  local rest = len - 1
  local name = CHAT_ACTIONS[action] or string.format("Action %d", action)
  if pinfo then pinfo.cols.info:append(" Chat Room: " .. name) end

  if action == 1 or action == 2 then
    -- Room Info / Login: CoAP options, and for Room Info an optional
    -- UTF-8 description after the terminator.
    local opts_end = dissect_chat_options(payload, 2, subtree, tvb, action)
    if action == 1 and opts_end <= len then
      subtree:add(f.cr_desc, tvb(opts_end - 1, len - opts_end + 1),
                  sub(payload, opts_end, len))
    end

  elseif action == 5 then
    -- Fetch Messages: 4-byte timestamp + 1-byte max count.
    if rest >= 5 then
      local ts = 0
      for i = 2, 5 do ts = ts * 256 + byte_at(payload, i) end
      subtree:add(f.cr_timestamp, tvb(1, 4), ts)
      subtree:add(f.cr_max_count, tvb(5, 1), byte_at(payload, 6))
    end

  elseif rest > 0 then
    -- Admin Command and Room Update carry bodies the spec leaves opaque,
    -- as does the reference implementation.
    subtree:add(f.cr_body, tvb(1, rest)):set_text(
      string.format("%s body (%d bytes)", name, rest))
  end
end

-- ──────────────────────────────────────────────────────────────────────────
-- Node Management dissector (ULCP frames carried over the mesh)
--
-- Wire layout (docs/protocol-legacy/src/app-node-management.md):
--   [TOKEN:2] [OPTIONS] [0xFF] [FRAME]
-- Direction is the payload type—8 is a request, 9 a response—and the one
-- frame that follows the terminator runs to the end of the payload, which
-- is why it carries no length of its own.
-- ──────────────────────────────────────────────────────────────────────────
local function dissect_node_management(payload, subtree, tvb, pinfo, ctx, is_response)
  local len  = #payload
  local kind = is_response and "response" or "request"

  if len < 2 then
    if ctx and ctx.flag then
      ctx.flag(subtree, tvb(0, len), string.format(
        "Node Management payload must carry a 2-octet token (has %d byte%s)",
        len, len == 1 and "" or "s"))
    end
    return
  end

  local token = uint16_be(payload, 1)
  subtree:add(f.nm_token, tvb(0, 2), token)
  if pinfo then
    pinfo.cols.info:append(string.format(" Node Mgmt: %s (token 0x%04X)",
                                         kind, token))
  end

  -- Options block, then the embedded frame after the terminator.
  local opts_module
  pcall(function() opts_module = require("options") end)

  local off = 3  -- 1-indexed: after TOKEN(2)
  local opts_end = off
  if opts_module and off <= len then
    local scan_ok = pcall(function()
      opts_end = off + opts_module.scan_length(payload, off)
    end)
    if not scan_ok then opts_end = off end
  end

  local opts_len = opts_end - off
  if opts_len > 1 or (opts_len == 1 and byte_at(payload, off) ~= 0xFF) then
    local opts_tree = subtree:add(f.nm_opts, tvb(off - 1, opts_len))
    opts_tree:set_text("Options (" .. opts_len .. " bytes)")
    pcall(function()
      local pos = 1
      for num, val, consumed in opts_module.decode(payload, off) do
        local v_len   = #val
        local opt_tvb = tvb(off - 1 + pos - 1, consumed)
        if num == 1 then
          opts_tree:add(f.nm_cursor, tvb(off - 1 + pos - 1 + consumed - v_len, v_len))
        elseif num == 2 then
          local v = 0
          for i = 1, v_len do v = v * 256 + byte_at(val, i) end
          opts_tree:add(f.nm_remaining, opt_tvb, v)
        else
          opts_tree:add(f.nm_unknown, opt_tvb):set_text(
            string.format("Unknown Option %d (%d bytes)", num, v_len))
        end
        pos = pos + consumed
      end
    end)
  end

  -- Exactly one ULCP frame, extending to the end of the payload. The
  -- terminator is always present, since the frame always follows it.
  if opts_end > len then
    if ctx and ctx.flag then
      ctx.flag(subtree, tvb(0, len),
        "Node Management payload must carry one ULCP frame after the end-of-options marker")
    end
    return
  end

  local frame_len  = len - opts_end + 1
  local frame_tree = subtree:add(f.nm_frame, tvb(opts_end - 1, frame_len))
  frame_tree:set_text(string.format("Frame (%d bytes)", frame_len))

  -- Correlation here is by token, so the frame's TID means nothing and the
  -- sender is required to zero it.
  local tid = byte_at(payload, opts_end) & 0x07
  if tid ~= 0 and ctx and ctx.flag then
    ctx.flag(frame_tree, tvb(opts_end - 1, 1), string.format(
      "Node Management frame must have its TID bits set to zero (is %d)", tid))
  end

  local ulcp
  pcall(function() ulcp = require("ulcp") end)

  -- The payload type fixes which way the exchange runs, so a frame carrying
  -- a command that travels the other way cannot be acted on: a device
  -- answers such a request STATUS_INVALID_COMMAND, and a response is only
  -- ever what the device would have emitted on a local binding.
  if ulcp and frame_len >= 2 and ctx and ctx.flag then
    local cmd  = byte_at(payload, opts_end + 1)
    local name = ulcp.COMMANDS and ulcp.COMMANDS[cmd]
    if name then
      local wrong_way
      if is_response then wrong_way = ulcp.COMMAND_TO_DEVICE[cmd]
      else                wrong_way = ulcp.COMMAND_TO_HOST[cmd]
      end
      if ulcp.COMMAND_LOCAL_ONLY and ulcp.COMMAND_LOCAL_ONLY[cmd] then
        ctx.flag(frame_tree, tvb(opts_end, 1), string.format(
          "Node Management %s must not carry %s, which concerns the local session",
          kind, name))
      elseif wrong_way then
        ctx.flag(frame_tree, tvb(opts_end, 1), string.format(
          "Node Management %s must not carry %s, which travels %s",
          kind, name,
          is_response and "toward the device" or "toward the administrator"))
      end
    end
  end

  if ulcp and ulcp.dissect_frame then
    pcall(ulcp.dissect_frame, tvb(opts_end - 1, frame_len):tvb(), pinfo, frame_tree,
          is_response and "Device → Administrator" or "Administrator → Device")
  end
end

-- ──────────────────────────────────────────────────────────────────────────
-- Meet dissector (contact exchange between session keys)
--
-- Wire layout (docs/protocol-legacy/src/app-meet.md):
--   [VERSION:1] [KIND:1] [BODY]
-- Every body but Identity's has an exact length; Identity's is the sender's
-- long-term key followed by a node identity payload to the end of the frame.
-- ──────────────────────────────────────────────────────────────────────────
local MEET_BODY_LEN = {[0]=2, [1]=32, [2]=16, [3]=16, [5]=1}

local function dissect_meet(payload, subtree, tvb, pinfo, ctx)
  local len = #payload
  local function flag(range, text)
    if ctx and ctx.flag then ctx.flag(subtree, range, text) end
  end

  if len < 2 then
    flag(tvb(0, len), "Meet payload must carry a version and a kind")
    return
  end
  local version = byte_at(payload, 1)
  subtree:add(f.meet_version, tvb(0, 1), version)
  if version ~= 1 then
    -- A newer version is not wrong, only unreadable here.
    if pinfo then pinfo.cols.info:append(string.format(" Meet: version %d", version)) end
    subtree:add(f.opaque, tvb(1)):set_text(string.format("Meet version %d data (%d bytes)",
                                                         version, len - 1))
    return
  end

  local kind = byte_at(payload, 2)
  local name = MEET_KINDS[kind]
  subtree:add(f.meet_kind, tvb(1, 1), kind)
  if not name then
    if pinfo then pinfo.cols.info:append(string.format(" Meet: kind %d", kind)) end
    flag(tvb(1, 1), string.format("Meet kind %d is not defined in version 1", kind))
    return
  end
  -- An Identity's node identity payload names itself in the Info column.
  if pinfo then pinfo.cols.info:append(kind == 4 and " Meet:" or " Meet: " .. name) end

  if ctx and ctx.pkt_type then
    local broadcast = ctx.pkt_type == BCST
    if kind == 0 and not broadcast then
      flag(tvb(1, 1), "Meet Hello must be carried in a broadcast")
    elseif kind ~= 0 and broadcast then
      flag(tvb(1, 1), string.format("Meet %s must be carried in a unicast", name))
    end
    if ctx.full_src == false then
      flag(tvb(1, 1), "Meet payload must carry its session key in full-key form (S=1)")
    end
  end

  local body_len = len - 2
  local want = MEET_BODY_LEN[kind]
  if want and body_len ~= want then
    flag(tvb(1, 1), string.format("Meet %s body must be %d bytes (is %d)", name, want, body_len))
    if body_len < want then return end
  end

  if kind == 0 then
    local model = uint16_be(payload, 3)
    subtree:add(f.meet_model, tvb(2, 2), model)
    if pinfo then pinfo.cols.info:append(string.format(" (model %d)", model)) end
  elseif kind == 1 then
    subtree:add(f.meet_commit, tvb(2, 32))
  elseif kind == 2 or kind == 3 then
    subtree:add(f.meet_nonce, tvb(2, 16))
  elseif kind == 5 then
    local reason = byte_at(payload, 3)
    subtree:add(f.meet_reason, tvb(2, 1), reason)
    if pinfo then
      pinfo.cols.info:append(" (" .. (MEET_REASONS[reason] or string.format("reason %d", reason)) .. ")")
    end
  elseif kind == 4 then
    if body_len < 34 then
      flag(tvb(1, 1), string.format(
        "Meet Identity must carry a 32-byte key and a node identity payload (has %d bytes)",
        body_len))
      return
    end
    subtree:add(f.meet_key, tvb(2, 32))
    local identity = payload:sub(35)
    dissect_node_identity(identity, subtree, tvb(34), ctx, pinfo)
    -- Options end at the end of the frame (unsigned) or at a 0xFF that
    -- exactly a signature follows.
    local opts_module
    pcall(function() opts_module = require("options") end)
    if opts_module then
      local ok, total, marker = pcall(opts_module.scan_length, identity, 3)
      if ok and marker then
        local after = #identity - (2 + total)
        if after ~= 64 then
          flag(tvb(34), string.format(
            "Meet Identity must carry exactly a 64-byte signature after its end-of-options marker (has %d bytes)",
            after))
        end
      end
    end
  end
end

-- ──────────────────────────────────────────────────────────────────────────
-- Public entry point: dissect(payload_bytes, parent_tree, pinfo, ks, crypto)
-- Called from umsh.lua with the decrypted/raw payload as a Lua string.
-- ──────────────────────────────────────────────────────────────────────────
function M.dissect(payload_bytes, parent_tree, pinfo, ks, crypto_mod, ctx)
  if not payload_bytes or #payload_bytes < 1 then return end

  local len  = #payload_bytes
  local ptype = payload_bytes:byte(1)
  local type_name = PAYLOAD_TYPES[ptype] or string.format("Unknown (0x%02X)", ptype)

  -- Build a fake Tvb so we can hand TvbRanges to tree:add()
  local tvb = make_tvb(payload_bytes, "UMSH Payload")

  -- Top-level subtree
  local subtree = parent_tree:add(proto, tvb(0))
  subtree:set_text(type_name .. " (" .. len .. " bytes)")
  subtree:add(f.type_byte, tvb(0, 1))

  -- Name the application protocol in the protocol column. CoAP sets its own
  -- when the payload reaches it.
  if pinfo and PROTO_COLUMN[ptype] then
    pinfo.cols.protocol = PROTO_COLUMN[ptype]
  end

  -- Not every payload type may ride every packet type.
  if ctx and ctx.flag and ctx.pkt_type then
    if ptype >= 0x80 or RESERVED_PAYLOAD_TYPES[ptype] then
      ctx.flag(subtree, tvb(0, 1), string.format(
        "Payload type 0x%02X is reserved", ptype))
    elseif ALLOWED_IN[ptype] and not ALLOWED_IN[ptype][ctx.pkt_type] then
      ctx.flag(subtree, tvb(0, 1), string.format(
        "%s payload must not be carried in a %s packet",
        type_name, PKT_TYPE_NAME[ctx.pkt_type] or "?"))
    elseif ptype ~= 0x03 and is_public_group_unicast(ctx) then
      flag_public_group_unicast(ctx, subtree, tvb(0, 1))
    end
  end

  -- Slice payload after the type byte
  local inner = payload_bytes:sub(2)
  local inner_len = #inner

  if ptype == 0x01 then
    -- Node Identity
    if inner_len >= 2 then
      dissect_node_identity(inner, subtree, tvb(1), ctx, pinfo)
    end

  elseif ptype == 0x02 then
    -- MAC Command
    dissect_mac_command(inner, subtree, inner_len > 0 and tvb(1) or tvb(0, 0), ctx, pinfo)

  elseif ptype == 0x03 then
    -- Text Message
    dissect_text_message(inner, subtree, inner_len > 0 and tvb(1) or tvb(0, 0), pinfo, ctx)

  elseif ptype == 0x05 then
    -- Chat-Room Message
    dissect_chat_room(inner, subtree, inner_len > 0 and tvb(1) or tvb(0, 0), pinfo)

  elseif ptype == 0x07 then
    -- CoAP: hand off to the built-in CoAP dissector
    local coap_dissector = Dissector.get("coap")
    if coap_dissector and inner_len > 0 then
      pcall(coap_dissector.call, coap_dissector, tvb(1):tvb(), pinfo, parent_tree)
    else
      if inner_len > 0 then
        subtree:add(f.opaque, tvb(1)):set_text(
          "CoAP payload (" .. inner_len .. " bytes)")
      end
    end

  elseif ptype == 0x08 or ptype == 0x09 then
    -- Node Management: the type is the direction.
    dissect_node_management(inner, subtree, inner_len > 0 and tvb(1) or tvb(0, 0),
                            pinfo, ctx, ptype == 0x09)

  elseif ptype == 0x0A then
    dissect_meet(inner, subtree, inner_len > 0 and tvb(1) or tvb(0, 0), pinfo, ctx)

  else
    -- Unspecified / unknown / raw
    if inner_len > 0 then
      subtree:add(f.opaque, tvb(1)):set_text(
        type_name .. " data (" .. inner_len .. " bytes)")
    end
  end
end

return M
