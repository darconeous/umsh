# UMSH iOS App—Feature Wishlist 2026-07-27

Checked against the app sources on 2026-07-30. `[x]` means the feature is
present in the shipping iOS app; `[ ]` means it is not, with a note where
something partial exists. Checking an item off is a statement about the iOS
UI, not about firmware or protocol support—several unchecked items already
work at the ULCP layer and only lack a phone-side surface.

## 1. Device Connection & Pairing

The underlying primitive: **connect to any UMSH device over BLE for configuration,
independently of which device (if any) is currently this phone's companion radio.**

- [x] Discover and connect to a UMSH device for configuration/setup.
  - [x] Works on an unconfigured device (first-time provisioning) and on an
    already-configured one (revisit/adjust).
  - [x] Works while another companion radio is actively paired and connected, so
    stand-alone devices can be set up in the field.
- [ ] Update/Change settings individually or from a pre-configured template for mass commissioning.
  —individual editing is done; there is a regional radio-profile preset, but no
  saveable multi-setting template.
- [x] Promote a connected device to this phone's companion radio.

Guided setup flows built on top of that primitive:

- [x] Set up a new device as a **tracker**.
- [x] Set up a new device as a **repeater**.
- [x] Set up a new device as this phone's **companion radio**.

## 2. Device Configuration (over BLE)

### Identity & presence
- [x] Name
- [x] Role
- [x] Mobile / fixed
- [ ] Location
- [ ] Advertisements
  - [x] Send a beacon on boot (`PROP_STARTUP_BEACON`, default on)
  - [x] Advertisement interval (`PROP_ADVERT_INTERVAL`, default: 4 hours)
  - [x] Beacon interval (`PROP_BEACON_INTERVAL`, default: 1 hour)
  - [ ] Include full key in advertisement (default: false)—a signed
        broadcast advertisement must carry its full key, so this would
        only apply to a form that is not currently sent
  - [ ] Group used for automatic advertisements
- [ ] Group membership—the groups the *device identity* has joined. Used for the device's own advertisements, group unicast addressing, and repeater filtering. Not used by the phone identity.

### Radio
- [x] Regional presets
- [x] LoRa settings (custom overrides to regional presets)—frequency, transmit
  power, bandwidth, spreading factor, coding rate
- [x] Duty cycle requirements (Custom overrides to regional presets)
- [ ] Amateur radio operation
  - [ ] Mode
    - [ ] Unlicensed/Licensed-Only
    - [ ] Hybrid
  - [ ] Callsign

### Repeater
- [x] Enabled / disabled
- [x] Supported regions
- [x] Default region
- [x] Minimum RSSI to flood-forward
- [x] Minimum SNR to flood-forward

### GNSS
- [x] Enabled / disabled
- [x] Location auto-update
  - [x] Enabled / disabled
  - [x] Default precision (0–7, higher is more precise)
- [x] Trust receiver time (when off, the receiver never sets the clock)

### Local UX & power
- [ ] Button functions
- [ ] Silent mode
- [ ] Power schedule
- [x] Time / date—set, sync from the phone, clear, and a timezone offset

### BLE security
- [ ] Pairing bonds: view / rename / delete
- [ ] Enter BLE pairing mode
- [ ] Set a PIN for the next pairing session

## 3. ULCP Device Actions (over BLE)

- [ ] Reboot
- [ ] Sleep / power-down
- [ ] Enter USB DFU mode
- [ ] Enter wireless DFU mode
- [x] Factory reset
- [ ] Send advertisement/beacon now (for device identity)
- [x] Find this device—locate alert (beep/flash), cancelled from the phone, by
  a button press on the device, or by its own timeout
- [ ] Backup Configuration (omits private keys)
- [ ] Restore Configuration (omits private keys)
- [ ] Out-of-range warning (Exact implementation TBD)

## 4. Phone-Local Settings

- [ ] Default hop count
- [ ] Flood region (Default is none)
- [ ] Default group

## 5. Peer Management

### Lists
- [x] View/list saved peers
	- [x] ordering selectable: alphabetic, heard recently, or latest messages
	- [x] filterable by role, string, favorite, etc.
	- [x] Display as list
    - [x] Display on a map
- [x] View/list transient peers (peers that have given us their full address but
  aren't on our peer list. They may have sent us a unicast message or it could be from an identity announcement)
- [x] Add a saved peer
	- [x] specified manually via URI or public key
	- [x] promoting a transient peer to saved
- [x] Remove a saved peer
- [x] Discover new peers

### Peer properties (observed)
- [x] Identity information, if any
  - [x] Official name
  - [x] Role
  - [x] Capabilities
  - [ ] Callsign
  - [x] Location
    - [ ] Map View of Location
- [x] Saved status
- [x] Last seen
- [x] Last-seen hop count
- [x] Last contacted date
- [x] Current source route
- [ ] Group used for group unicast, if any
- [ ] PFS session status

### Peer settings (user-assigned)
- [x] Alias
- [ ] Permissions
    * "Device Admin" (Administrative control of ULCP device)
    * "Identity Admin" (Administrative control of phone app)
    * "Read Sensors"
    * "Ping/Get Identity"
    * "Blacklisted" (Do not let these packets through ever)
- [x] "Shared with UMSH Device"—saved separately to this phone and to the
  companion radio's device identity
- [ ] Per-peer Notifications
    - [ ] Notify on received message
    - [ ] Notify on next time seen (advertisement, beacon, direct message, etc)
- [x] Favorite / unfavorite
	- [x] Favorited peers get a star in the upper-right corner of their icon.
- [ ] Peer categories (organizational / ACL)
- [x] Manually set source route
- [ ] Which group to use for group unicast, or none

### Peer actions
- [ ] Initiate / end a PFS session
- [x] Request an identity data update
- [ ] Discover a source route

## 6. Conversation Management

- [x] View existing text conversations
- [x] Start a new text conversation with a peer
- [x] Sorted by most recent activity. Unread messages should indicate in the row somehow.
- [x] Search from the conversation list
    - [ ] Message search
- [x] Conversation info sheet
- [ ] Select/Change a group for a conversation
- [ ] Participate in existing text conversations
	- [x] Send messages
	- [ ] Emote messages sent to you
	- [ ] Reply to messages sent to you
	- [x] Edit a previously sent message
	- [x] Delete a previously sent message
	- [ ] Properly display all of the above
- [x] Delete an existing text conversation
- [x] See metadata about a specific received message (hop count, routing path, etc.)
- [ ] Update app badge with unread message count
- [ ] Respond in text message notifications directly from the notification.
- [ ] See the peer avatar or group badge in the text message notification.

## 7. Group Management

Groups are joined per-identity. The phone identity and the companion radio's
device identity keep independent group sets with independent keys; a group
present in both is a convention, not a shared object.

The Public group and `EMERGENCY` are joined on first run with notifications off,
and can be left; leaving keeps the record so the join flow can offer them back.

- [x] List groups (both local and device)
- [x] Join a group (public groups with a name, private groups with a URI)
- [x] Leave a group
- [x] Create a new private group
- [ ] Configure a group
  - [x] Region
  - [x] Alias
  - [x] Local, device, or both—which identity has joined the group: the phone,
    the companion radio's device identity, or each of them separately
  - [ ] Allow other members to request identity and public key

## 8. Group Chat

Locally-joined groups only. A Group Chat is the phone identity participating, so
device-joined groups are out of scope by construction.

- [x] Group Chats are displayed alongside unicast chats in the conversations tab, not in a separate sheet or section. Group Chats are subject to the same ordering rules: new messages push conversations to the top.
- [x] Join a Group Chat—joining from Settings is membership alone; a
  conversation is created on request, or automatically when joined through the
  conversations tab. The Public group always has one while joined.
- [x] Participate in a Group Chat
- [x] Leave a Group Chat—removes the local transcript and keeps
  group membership
- [x] Request the identity of a Group Chat participant—sent over the group,
  filtered to the member's hint, routed by what their own frames showed
- [x] See metadata about a specific received group message
  - [x] hop count
  - [ ] routing path
  - [ ] way to jump to associated peer entry (if possible)
  - [ ] node address (or hint, if we don't have an address)
- [ ] Instead of showing "Delivered", show how many times we heard
      our message being repeated. Like "Repeated 1x"/"Repeated 3x",
      changing as repeated messages arrive. This is useful signal for the user. 
