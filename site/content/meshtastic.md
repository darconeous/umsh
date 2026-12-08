+++
title = "UMSH for Meshtastic users"
description = "What carries over from Meshtastic, what works differently, and what each one can do that the other can't."
weight = 7
+++

If you already use Meshtastic, a lot of UMSH will feel familiar: LoRa radios
paired to a phone, shared-key groups that work like channels, and messages that
hop from radio to radio. But the two don't talk to each other on the air, and
some of the habits Meshtastic teaches don't apply here. The biggest one: in
UMSH, your radio doesn't relay other people's messages unless you turn that on.
This page covers what's the same, what's different, and what you need to try
it.

UMSH is a technology preview. Expect changes that break compatibility, and
expect to reflash your radios when they land.

This page compares UMSH with Meshtastic 2.7, the current release. Where
Meshtastic 2.8, still in alpha, changes something, the page says so. For a
byte-by-byte protocol comparison, see
[Comparison with Meshtastic](/docs/protocol/meshtastic-comparison.html) in the
specification.

## What you need

- **A phone**: an iPhone running iOS 18 or later, or an Android phone running
  Android 12 or later, with the [UMSH app](/app/) beta. A communicator, a
  radio with its own screen and keyboard (the
  [T-Deck or T-LoRa Pager](/hardware/)), works without a phone.
- **A supported radio.** Every board UMSH supports also runs Meshtastic, but
  most boards that run Meshtastic aren't supported yet. The
  [hardware page](/hardware/) has the list, and the [web flasher](/flasher/)
  installs UMSH from your browser.
- **Someone to talk to.** UMSH is still small. You'll need a second radio, or
  people near you who also run UMSH.
## UMSH is a separate network

UMSH runs alongside Meshtastic rather than inside it. A radio running UMSH isn't
a Meshtastic radio while it does, and on UMSH you'll have a new identity and
you'll need to rebuild your contact list.

You can flash a radio back to Meshtastic whenever you like. Your Meshtastic
identity, including its keys, lives on the radio, and flashing UMSH can erase
it. If you'll want it back, back up your keys and settings from the Meshtastic
app before you flash.

## What carries over

The ideas, mostly:

- **A companion radio paired to a phone.** You pair the app with a radio over
  Bluetooth, and the radio does the listening.
- **Channels are shared keys.** UMSH calls them groups. Everyone starts in the
  `Public` group, and you join private groups with a link or QR code. UMSH adds
  public groups you join just by typing a name.
- **Messages flood.** A message spreads from radio to radio, up to a hop limit
  the sender chooses.
- **Direct messages are encrypted end to end.** Since Meshtastic 2.5, direct
  messages use public-key encryption. In UMSH they always do.
- **Remote management uses keys.** Like Meshtastic's admin keys, a UMSH device
  keeps a list of the people allowed to manage it.

## Not every radio relays

In Meshtastic, every node relays by default. Unless you pick a role like Client
Mute, your handheld repeats other people's messages, and a mesh forms out of
whoever has a radio switched on.

In UMSH, forwarding is off on every device until you turn it on. Radios that
carry other people's traffic are called *repeaters*, and they're usually set up
on purpose, somewhere high, with good power. The radio paired to your phone
only sends and receives your own traffic.

Forwarding has three settings:

- **Off**, the default. Like Meshtastic's Client Mute.
- **On.** The device is a repeater, like a Meshtastic Router on a hilltop.
- **Adaptive.** Like Meshtastic's default Client role, the device skips a
  flood it has already heard another radio carry, so it fills gaps without
  adding to the traffic where repeaters already reach. It also stops
  forwarding when its battery is low. If there are no repeaters near you,
  Adaptive lets your radios carry each other's messages.

So a UMSH mesh doesn't build itself out of everyone's handhelds by default.
Handhelds can still form one, the way Meshtastic radios do, once you turn on
Adaptive; otherwise, someone has to put up repeaters. Left off, a radio in
your pocket doesn't spend its battery or airtime carrying other people's
traffic.

## Your identity lives in the app

In Meshtastic, your identity belongs to the radio: its node number, names, and
keys are stored on the radio, and the phone app is a window onto it. In UMSH,
your identity lives on your phone, in the app. You can switch radios freely,
but for now you can't back your identity up or move it to a new phone. If you
lose or replace the phone, you start over with a new identity.

The radio has an identity of its own, which it uses when it repeats or when
someone manages it over the mesh, but your messages are sent as you. That's
why you can switch to a different radio and carry on, without moving anything
from the old one.

## Addresses and hints

In Meshtastic, a node is known by its node number, like `!a1b2c3d4`, and its
public key is stored alongside it. In UMSH, your address *is* your public key,
written out as 44 letters and digits. You'll rarely type one. Because the
address is the key, there's no separate key to learn, pin, or get out of step
with the address.

Day to day, you'll see a short tag instead, called a hint, like `9Xk2`. It's
the start of the node's address, and it plays the part Meshtastic's short name
does: a quick way to tell nodes apart. A `*` means the hint doesn't settle
the next character, as in `9Xk*`. Repeaters in a route are known by a shorter
hint, usually shown like `H1*`, or by name if your app knows them. There's
no separate short name; your name is whatever you set in the app.

## Contacts aren't automatic

Meshtastic adds every node it hears to your node list, and you can message any
of them once it has their key. UMSH shows the nodes it hears too, in the app's
Discover screen and on its map, but they don't become contacts on their own.
The app calls contacts *peers*, and you add the ones you want:

- **Scan their QR code, open a `umsh:` link they sent you, or paste their
  address.**
- **Exchange in person.** Two people standing together can swap contacts
  without typing anything. Both screens show a six-digit code. If the codes
  match, each of you presses Same, and your phone sends your identity only when
  you do.
- **Hear them on the air.** A node's advertisement carries its name and key,
  signed by that key, and the Discover screen can ask nearby nodes to identify
  themselves. You save the ones you want.

## Groups

Groups work much as Meshtastic channels do, with a few differences:

- **You start with two.** Everyone starts out joined to the `Public` group, the
  counterpart to Meshtastic's default channel (the one shown as LongFast), and
  the `EMERGENCY` group, described below. Like Meshtastic's default channel,
  `Public` uses a key everyone knows, so it isn't private.
- **Groups don't change your radio.** In Meshtastic, the primary channel's
  name picks the radio frequency unless you set a frequency slot, and a shared
  channel link can carry radio settings too. In UMSH, groups and radio
  settings are separate. Joining or renaming a group never moves you to
  another frequency.
- **More than eight.** Meshtastic holds up to eight channels. The UMSH app
  holds up to 32 groups, counting `Public` and `EMERGENCY`.
- **Groups you join by name.** The app calls these public groups: you join one
  by typing its name, and anyone who knows the name can join, so they aren't
  private.
- **Private groups** have a random key, shared as an invitation link or QR
  code.
- **Missed messages can often be recovered.** Group chat messages are numbered
  per sender, so the app notices a gap. If you've sent to the group
  recently, it asks the sender for what's missing on its own; otherwise, you
  can tap the gap to ask. This works for a short while after the message was
  sent, and only if the app knows the sender's full key. This is different
  from Meshtastic's Store & Forward, which keeps history on a server node for
  radios that were offline.
- **The `EMERGENCY` group** has stricter rules: messages are never
  encrypted, always carry the sender's full key, and are always signed. You
  have to agree to an emergency-use prompt before your device will send to it.

## Messages

- **Longer messages.** The Meshtastic apps stop you at 200 bytes. A UMSH
  message too long for one packet is sent in parts, up to about 1,600 bytes,
  and the app can ask for any parts that went missing.
- **Replies and reactions** work in both.
- **Edits and deletions.** In UMSH you can edit a message you sent within the
  last four hours, or delete one for everyone. Meshtastic has no way to change
  a message once it's sent.
- **What "delivered" means.** In both, a direct message shows as delivered
  once the recipient confirms it. On a channel, Meshtastic shows a message as
  delivered to the mesh once any node relays it. In a group, UMSH shows which
  repeaters it heard carrying your message, like "Sent via" a repeater, or
  "Heard 3 repeats".

## Delivery and routing

When your device doesn't have a route to someone yet, the message floods and
records the repeaters it passes through. The recipient uses that record as its
route back to you, and its acknowledgment carries a record of its own, so your
side learns a route too. After that, messages between the two of you follow
that route instead of flooding.

Meshtastic 2.6 and later learn routes too, but each radio knows only the next
radio to hand a message to. A UMSH route names every repeater along the way,
and each one listens for the next to carry the packet, retrying up to three
times if it doesn't. A Meshtastic relay also listens for the next radio, and
resends once as a flood. In UMSH, when a route fails, the sender falls back to
a flood.

A repeater can also be set to ignore floods it heard too weakly to pass along
reliably.

### Routes that end in a flood

A UMSH message can follow a route through specific repeaters and then flood
from the end of it. Meshtastic has no way to do this: a packet can name only
the next radio, not a route. UMSH can because its routing instructions are
separate pieces that a packet combines freely, and the app puts this one to
work:

- **Finding someone who's moved.** When the person you're messaging might have
  moved since the route was learned, the message follows the known route and
  then floods one more hop past its end, without you doing anything. If
  they've moved a little, it still finds them, without flooding the whole
  mesh.
- **Reaching a distant area.** You can pick the repeaters yourself, ending near
  the person you're trying to reach, and choose how far the message floods
  once it gets there ("Then flood" in the manual path editor). It crosses the
  mesh without spreading, then fans out only where the person is.

### Seeing the path

Meshtastic's traceroute is a separate request that shows the path both ways,
with the signal at each hop. In UMSH, any message can record its path as it
goes, and the app's Ping is a small request that shows the path back, with
the signal measured at each step.

## Counting hops

UMSH counts every transmission as a hop. A node you hear directly is one hop
away, which the app shows as Direct, and a message that went through one
repeater traveled two hops. Meshtastic counts only the radios in between, so
it puts a direct neighbor at "zero hops" (its apps show it as direct), and a
Meshtastic message through one relay is "one hop" away. A node Meshtastic
calls "two hops" away is three hops in UMSH.

Hop limits count relays in both, and in both the sender sets them. A limit of
3 lets a message pass through up to three relays, whether it's Meshtastic's
hop limit or a UMSH group's maximum hops. In UMSH, each group you add has
a maximum-hops setting for the messages you send to it; for `Public` and
`EMERGENCY` it's fixed at 10.

The defaults differ. Meshtastic's hop limit is 3, with a maximum of 7. The UMSH
app lets a flood cross up to 10 repeaters, with a maximum of 15. That suits a
mesh where only repeaters relay: a hop in UMSH is usually a repeater on a hill,
not the next handheld down the street.

## Regions

The word "region" means two different things in the two networks.

**In Meshtastic, the region is your legal radio band**, like US or EU_868, and
your radio won't transmit until you set it. In UMSH, you choose the radio band
with a radio preset, described below.

**In UMSH, a region is an area that floods stay inside.** Repeaters can be told
which regions they forward for, so a message tagged for one area doesn't
spread into the next. Meshtastic has nothing like it: a message floods in
every direction until its hop limit runs out.

**You don't have to set anything as you travel.** A message you send normally
carries no region. The first repeater that floods it and has a default region
adds that region, which keeps repeaters that serve only other regions from
carrying it further. Wherever you go, the repeaters near you tag your traffic
for that area, without you changing anything on your phone or radio.

**Repeaters are set up for where they are.** When you set up a repeater with
the app, it uses your phone's location to look up nearby regions in UMSH's
[region database](/regions/). It fills in the regions the repeater forwards
for and its default region. You can change them before you apply. A repeater
with no regions set forwards floods from every region.

You can also give a group a region of its own in the app, if you want its
messages kept to a particular area.

## Locations and announcements

Meshtastic 2.7 shares your approximate position on the primary channel by
default, about once an hour and more often while you're moving, and announces
each node's name and key every three hours. (Meshtastic 2.8 makes position
sharing opt-in.)

UMSH shares less by default:

- **Your location is off unless you turn it on.** In the app, it's under
  Settings, in your identity. When it's on, your location rides along when your
  identity is announced or requested; there's no separate position broadcast.
  The app's map shows the nodes that have shared one.
- **Advertisements** carry a node's identity: name, role, capabilities, and
  optionally a location. By default, a radio advertises about every four
  hours, and the scheduled ones don't flood. The app's own identity has a
  separate schedule, which is off by default and runs only while the app is
  open.
- **Beacons** are small, hourly by default, and help other nodes find a route
  to a fixed device like a repeater.

## Repeaters and management

A device keeps a list of its administrators' public keys, up to eight, and it
ignores management requests from anyone not on the list without answering
them.

To set up a repeater, open Settings in the app, tap "Set up a device…", and
choose "Set up a repeater". The app turns on forwarding and adds your phone to
the device's Administrators list for you. After that, you can manage it over
the mesh from the app, including its radio settings and the regions it
forwards for.

On a computer, the `umshctl` command-line tool can do the same, over USB or over
the mesh, much as the Meshtastic CLI does. It's built from the
[source repository](https://github.com/darconeous/umsh).

## Radio settings

Like a new Meshtastic radio, a new UMSH device stays silent: its radio is off
until the app sets it up, or until you turn it on yourself. Its default
setting is 917.5 MHz with 500 kHz bandwidth at SF10, for the United States and
Canada. That uses about a third of LongFast's airtime, with roughly the range
per hop of Meshtastic's MediumFast. In the US, it's also on a different
frequency from LongFast's usual 906.875 MHz, so the two don't step on each
other.

Pairing a new radio with the app turns it on with that default. Elsewhere,
change it to a preset for your area in the app's radio settings right after
you pair. The list has MeshCore's settings for many countries; if yours isn't
there, enter custom settings that fit your local rules. Meshtastic's presets,
like LongFast, aren't in the list.

Even on the same frequency and settings, UMSH and Meshtastic can't understand
each other; they just share the airtime. There's also no way for a UMSH
repeater to carry Meshtastic traffic.

## What UMSH has that Meshtastic doesn't

- **Forward secrecy.** When a contact opens a forward-secret session with you,
  your messages to each other go under it, and its keys are erased when it
  ends. Someone who steals a key later can't read those messages. The app shows
  them in violet. Meshtastic's direct messages always use the same pair of
  keys, so a stolen key unlocks every recorded one.
- **Group messages that can't be tampered with.** Meshtastic encrypts channel
  traffic, including positions and acknowledgments, but doesn't check it for
  changes, so someone without the key can alter a message in flight if they
  can guess what it says. A UMSH group message carries a check that catches
  any change to what it says or who it claims to be from, and outsiders can't
  add messages to a group. In a group anyone can join, like `Public`,
  everyone holds the key, so this matters most in private groups. In both
  networks, a member who holds the key can still pose as another member,
  except in `EMERGENCY`, where every message is signed. Meshtastic 2.8 adds
  optional message signing and an experimental setting for checked channels.
- **Less on display.** Every Meshtastic packet starts with its sender's and
  recipient's full node numbers, unencrypted, even on a private channel. A UMSH
  packet usually carries only a short hint of each address, and an encrypted
  group message hides its sender from anyone outside the group. A
  forward-secret session goes further: it uses temporary addresses, so its
  packets carry hints that don't match either person's usual one.
- **Replay protection.** Meshtastic remembers a limited number of recent
  packets and forgets them when it restarts, so a
  recorded message can be played back later and accepted again. UMSH numbers
  each sender's packets, so a replayed direct message from a contact is
  recognized and dropped. Group and channel messages, except signed ones like
  those in `EMERGENCY`, rely on a duplicate check in both networks.
- **Longer messages, edits, and deletions.**
- **Routes and regions.** Routes through named repeaters, routes that end in a
  flood, and regions that keep floods local.
- **IP transport.** Computers on the same local network can form a UMSH mesh
  over IP multicast with no radio at all, and a bridge can join separate meshes
  over the internet if someone runs one. A radio with Wi-Fi can join either,
  and the app can set that up, but the phone itself can't join over IP.

  Meshtastic links meshes through an MQTT server. Messages that come down from
  the server keep their hop limit, so on a private server they flood the
  receiving mesh like local traffic; the public server limits them to radios
  in direct range of a gateway. In UMSH, each crossing from one radio mesh to
  another uses up two of a flood's hops, and repeaters set up for other
  regions don't pass it on, so a bridge can link places without burying each
  in the other's traffic.

## What Meshtastic has that UMSH doesn't

- **Maturity.** Meshtastic has a huge deployed network, apps for Android, iOS,
  the web, and the command line, support for far more boards, and far more
  real-world testing.
- **Telemetry and sensors.** Meshtastic can share battery levels and sensor
  readings, and has waypoints. UMSH can share a location in your identity and
  read the battery of a device you manage, but it doesn't broadcast telemetry
  or support sensors for guests yet.
- **A public map and a public server.** UMSH has no public map, and no public
  server to link meshes through.
- **Store & Forward**, for catching up after being offline, plus canned
  messages, range tests, TAK integration, and many other modules.
- **Amateur radio mode in the apps.** Meshtastic's licensed mode turns off
  encryption and sets your callsign. The UMSH protocol defines an
  authentication-only mode with callsign fields, but the apps don't offer it
  yet.
- **Slightly smaller channel packets.** A Meshtastic channel message carries a
  few bytes less overhead than a UMSH group message, largely because it carries
  no check against tampering.

## Quick reference

| In Meshtastic | In UMSH |
|---|---|
| Node list | Discover, and the peers you save |
| Node number (`!a1b2c3d4`) | Address (your public key) |
| Short name | Hint (`9Xk2`) |
| Channel | Group |
| Default channel (shown as LongFast) | The `Public` group |
| Channel link or QR code | Invitation link or QR code |
| Region and modem preset | Radio preset |
| Client Mute | Forwarding off (the default) |
| Client (the default) | Closest to Adaptive forwarding |
| Router | Forwarding on (a repeater) |
| Traceroute | Ping |
| Admin key | Administrator |
| "Zero hops" (direct) | One hop (Direct) |
