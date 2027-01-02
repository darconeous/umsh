# ULCP: Command and Property Index

Every numeric identifier the protocol defines, and where it is specified.

## Commands

Id | Mnemonic                                                     | Dir          | Gated by
---|--------------------------------------------------------------|--------------|----------
0  | [`CMD_NOP`](ulcp-core.md#cmd-noop)                           | Host->Device | —
1  | [`CMD_RST`](ulcp-core.md#cmd-reset)                          | Host->Device | —
2  | [`CMD_PROP_GET`](ulcp-core.md#cmd-prop-get)                  | Host->Device | —
3  | [`CMD_PROP_SET`](ulcp-core.md#cmd-prop-set)                  | Host->Device | —
4  | [`CMD_PROP_INSERT`](ulcp-core.md#cmd-prop-insert)            | Host->Device | —
5  | [`CMD_PROP_REMOVE`](ulcp-core.md#cmd-prop-remove)            | Host->Device | —
6  | [`CMD_PROP_IS`](ulcp-core.md#cmd-prop-is)                    | Device->Host | —
7  | [`CMD_PROP_INSERTED`](ulcp-core.md#cmd-prop-inserted)        | Device->Host | —
8  | [`CMD_PROP_REMOVED`](ulcp-core.md#cmd-prop-removed)          | Device->Host | —
9  | [`CMD_STR_SEND`](ulcp-transport.md#cmd-str-send)             | Host->Device | —
10 | [`CMD_STR_RECV`](ulcp-transport.md#cmd-str-recv)             | Device->Host | —
11 | [`CMD_QUEUE_DRAIN`](ulcp-host.md#cmd-queue-drain)            | Host->Device | `CAP_HOST_RX_QUEUE`
12 | [`CMD_SAVE`](ulcp-saved-state.md#cmd-save)                   | Host->Device | `CAP_SAVE`
13 | [`CMD_CLEAR`](ulcp-saved-state.md#cmd-clear)                 | Host->Device | —
14 | [`CMD_RESTORE`](ulcp-saved-state.md#cmd-restore)             | Host->Device | `CAP_SAVE`
15 | [`CMD_FACTORY_RESET`](ulcp-saved-state.md#cmd-factory-reset) | Host->Device | `CAP_REBOOT`
16 | [`CMD_REBOOT`](ulcp-core.md#cmd-reboot)                      | Host->Device | `CAP_REBOOT`
17 | [`CMD_DFU`](ulcp-core.md#cmd-dfu)                            | Host->Device | `CAP_REBOOT`
19 | [`CMD_ANNOUNCE`](ulcp-device.md#cmd-announce)                | Host->Device | `CAP_ADVERT`
21 | [`CMD_PROP_MULTI_GET`](ulcp-core.md#cmd-prop-multi-get)      | Host->Device | `CAP_CMD_MULTI`
22 | [`CMD_PROP_MULTI_SET`](ulcp-core.md#cmd-prop-multi-set)      | Host->Device | `CAP_CMD_MULTI`
23 | [`CMD_PROP_ARE`](ulcp-core.md#cmd-prop-are)                  | Device->Host | `CAP_CMD_MULTI`
24 | [`CMD_SESSION_DID_END`](ulcp-core.md#cmd-session-did-end)    | Device->Host | —
25 | [`CMD_I2C_TRANSFER`](ulcp-i2c.md#cmd-i2c-transfer)           | Host->Device | `CAP_I2C`
26 | [`CMD_I2C_RESULT`](ulcp-i2c.md#cmd-i2c-result)               | Device->Host | `CAP_I2C`
27 | [`CMD_I2C_SCAN`](ulcp-i2c.md#cmd-i2c-scan)                   | Host->Device | `CAP_I2C`
28 | [`CMD_SESSION_START`](ulcp-core.md#cmd-session-start)        | Host->Device | —
29 | [`CMD_SESSION_DID_START`](ulcp-core.md#cmd-session-did-start) | Device->Host | —

Command identifiers are 7-bit; 18, 20, and 30–127 are unassigned.

## Properties and Streams

Identifiers are allocated by state class; see
[Property Allocation](ulcp-core.md#property-allocation).

Id   | Mnemonic                                                                              | Commands                   | Gated by
-----|---------------------------------------------------------------------------------------|----------------------------|----------
0    | [`PROP_LAST_STATUS`](ulcp-core.md#prop-last-status)                                   | Get, Is                    | —
1    | [`PROP_PROTOCOL_VERSION`](ulcp-core.md#prop-protocol-version)                         | Get                        | —
2    | [`PROP_DEV_VERSION`](ulcp-core.md#prop-dev-version)                                   | Get                        | —
3    | [`PROP_INTERFACE_TYPE`](ulcp-core.md#prop-interface-type)                             | Get                        | —
4    | [`PROP_DEV_MODEL`](ulcp-core.md#prop-dev-model)                                       | Get                        | —
5    | [`PROP_CAPS`](ulcp-core.md#prop-caps)                                                 | Get                        | —
6    | [`PROP_UPTIME`](ulcp-core.md#prop-uptime)                                             | Get                        | —
7    | [`PROP_RESET_REASON`](ulcp-core.md#prop-reset-reason)                                 | Get                        | —
8    | [`PROP_PANIC_MESSAGE`](ulcp-core.md#prop-panic-message)                               | Get                        | —
32   | [`PROP_PHY_ENABLED`](ulcp-radio.md#prop-phy-enabled)                                  | Get, Set                   | —
35   | [`PROP_PHY_FREQ`](ulcp-radio.md#prop-phy-freq)                                        | Get, Set                   | —
37   | [`PROP_PHY_TX_POWER`](ulcp-radio.md#prop-phy-tx-power)                                | Get, Set                   | —
38   | [`PROP_PHY_RSSI`](ulcp-radio.md#prop-phy-rssi)                                        | Get                        | —
39   | [`PROP_PHY_LORA_BW`](ulcp-radio.md#prop-phy-lora-bw)                                  | Get, Set                   | `CAP_PHY_LORA`
40   | [`PROP_PHY_LORA_SF`](ulcp-radio.md#prop-phy-lora-sf)                                  | Get, Set                   | `CAP_PHY_LORA`
41   | [`PROP_PHY_LORA_CR`](ulcp-radio.md#prop-phy-lora-cr)                                  | Get, Set                   | `CAP_PHY_LORA`
42   | [`PROP_PHY_MTU`](ulcp-radio.md#prop-phy-mtu)                                          | Get                        | —
43   | [`PROP_PHY_LORA_SW`](ulcp-radio.md#prop-phy-lora-sw)                                  | Get, Set                   | `CAP_PHY_LORA`
44   | [`PROP_PHY_T_FRAME`](ulcp-radio.md#prop-phy-t-frame)                                  | Get                        | —
45   | [`PROP_PHY_DUTY_CYCLED_RX`](ulcp-radio.md#prop-phy-duty-cycled-rx)                    | Get, Set                   | —
46   | [`PROP_PHY_RX_GAIN`](ulcp-radio.md#prop-phy-rx-gain)                                  | Get, Set                   | —
48   | [`PROP_MAC_PROMISCUOUS`](ulcp-host.md#prop-mac-promiscuous)                           | Get, Set                   | `CAP_HOST_FILTER`
49   | [`PROP_SAVED`](ulcp-saved-state.md#prop-saved)                                        | Get                        | `CAP_SAVE`
50   | [`PROP_MAC_BACKHAUL`](ulcp-host.md#prop-mac-backhaul)                                 | Get, Set                   | `CAP_MAC_BACKHAUL`
51   | [`PROP_NODE_MSG_LISTEN`](ulcp-node-messaging.md#prop-node-msg-listen)                 | Get, Set                   | `CAP_NODE_MSG`
64   | [`PROP_DEV_KEY`](ulcp-device.md#prop-dev-key)                                         | Get                        | `CAP_DEV_IDENTITY`
65   | [`PROP_DEV_PRIVATE_KEY`](ulcp-device.md#prop-dev-private-key)                         | Set                        | `CAP_DEV_IDENTITY`
66   | [`PROP_DEV_GROUP_KEYS`](ulcp-device.md#prop-dev-group-keys)                           | Get, Set, Insert, Remove   | `CAP_DEV_IDENTITY`
67   | [`PROP_DEV_PEERS`](ulcp-device.md#prop-dev-peers)                                     | Get, Set, Insert, Remove   | `CAP_DEV_IDENTITY`
68   | [`PROP_DEV_NAME`](ulcp-device.md#prop-dev-name)                                       | Get, Set                   | `CAP_DEV_NAME`
69   | [`PROP_BATTERY`](ulcp-device.md#prop-battery)                                         | Get, Is                    | `CAP_BATTERY`
70   | [`PROP_MAC_REPEATER_MODE`](ulcp-device.md#prop-mac-repeater-mode)               | Get, Set                   | `CAP_REPEATER`
71   | [`PROP_IDENT`](ulcp-device.md#prop-ident)                                             | Get                        | `CAP_IDENT`
72   | [`PROP_IDENT_ROLE`](ulcp-device.md#prop-ident-role)                                   | Get, Set                   | `CAP_IDENT`
73   | [`PROP_IDENT_MOBILE`](ulcp-device.md#prop-ident-mobile)                               | Get, Set                   | `CAP_IDENT`
74   | [`PROP_MAC_REPEATER_REGIONS`](ulcp-device.md#prop-mac-repeater-regions)               | Get, Set                   | `CAP_REPEATER`
75   | [`PROP_MAC_REPEATER_DEFAULT_REGION`](ulcp-device.md#prop-mac-repeater-default-region) | Get, Set                   | `CAP_REPEATER`
76   | [`PROP_MAC_REPEATER_MIN_RSSI`](ulcp-device.md#prop-mac-repeater-min-rssi)             | Get, Set                   | `CAP_REPEATER`
77   | [`PROP_MAC_REPEATER_MIN_SNR`](ulcp-device.md#prop-mac-repeater-min-snr)               | Get, Set                   | `CAP_REPEATER`
78   | [`PROP_DEV_DISCOVERABLE`](ulcp-device.md#prop-dev-discoverable)                       | Get, Set                   | `CAP_DEV_IDENTITY`
79   | [`PROP_ALERT`](ulcp-device.md#prop-alert)                                             | Get, Set, Is               | `CAP_ALERT`
80   | [`PROP_ADVERT_INTERVAL`](ulcp-device.md#prop-advert-interval)                         | Get, Set                   | `CAP_ADVERT`
81   | [`PROP_BEACON_INTERVAL`](ulcp-device.md#prop-beacon-interval)                         | Get, Set                   | `CAP_ADVERT`
82   | [`PROP_STARTUP_BEACON`](ulcp-device.md#prop-startup-beacon)                           | Get, Set                   | `CAP_ADVERT`
83   | [`PROP_IDENT_LOCATION`](ulcp-device.md#prop-ident-location)                           | Get, Set                   | `CAP_IDENT`
84   | [`PROP_IDENT_ALTITUDE`](ulcp-device.md#prop-ident-altitude)                           | Get, Set                   | `CAP_IDENT`
85   | [`PROP_IDENT_CONTACT`](ulcp-device.md#prop-ident-contact)                             | Get                        | `CAP_IDENT`
86   | [`PROP_MAC_REPEATER_STATE`](ulcp-device.md#prop-mac-repeater-state)                   | Get                        | `CAP_REPEATER`, `CAP_STATS`
88   | [`PROP_GNSS_ENABLED`](ulcp-device.md#prop-gnss-enabled)                               | Get, Set                   | `CAP_GNSS`
89   | [`PROP_GNSS_LOCATION`](ulcp-device.md#prop-gnss-location)                             | Get, Is                    | `CAP_GNSS`
90   | [`PROP_GNSS_ALTITUDE`](ulcp-device.md#prop-gnss-altitude)                             | Get                        | `CAP_GNSS`
91   | [`PROP_GNSS_FIX`](ulcp-device.md#prop-gnss-fix)                                       | Get, Is                    | `CAP_GNSS`
92   | [`PROP_GNSS_PRECISION`](ulcp-device.md#prop-gnss-precision)                           | Get                        | `CAP_GNSS`
93   | [`PROP_GNSS_SATELLITES`](ulcp-device.md#prop-gnss-satellites)                         | Get                        | `CAP_GNSS`
94   | [`PROP_ILLUMINANCE`](ulcp-device.md#prop-illuminance)                                 | Get                        | `CAP_ILLUMINANCE`
95   | [`PROP_TEMPERATURES`](ulcp-device.md#prop-temperatures) | Get | `CAP_TEMPERATURE`
96   | [`PROP_HOST_KEY`](ulcp-host.md#prop-host-key)                                         | Get, Set                   | `CAP_HOST_FILTER`
97   | [`PROP_HOST_GROUP_KEYS`](ulcp-host.md#prop-host-group-keys)                           | Get, Set, Insert, Remove   | `CAP_HOST_KEYS`
98   | [`PROP_HOST_PEER_KEYS`](ulcp-host.md#prop-host-peer-keys)                             | Get, Set, Insert, Remove   | `CAP_HOST_KEYS`
99   | [`PROP_HOST_RX_FILTERS`](ulcp-host.md#prop-host-rx-filters)                           | Get, Set, Insert, Remove   | `CAP_HOST_FILTER`
100  | [`PROP_HOST_AUTO_ACK`](ulcp-host.md#prop-host-auto-ack)                               | Get, Set                   | `CAP_HOST_AUTO_ACK`
101  | [`PROP_HOST_RX_QUEUE_COUNT`](ulcp-host.md#prop-host-rx-queue-count)                   | Get                        | `CAP_HOST_RX_QUEUE`
102  | [`PROP_HOST_RX_QUEUE_CAPACITY`](ulcp-host.md#prop-host-rx-queue-capacity)             | Get, Set                   | `CAP_HOST_RX_QUEUE`
103  | [`PROP_HOST_RX_QUEUE_DROPPED`](ulcp-host.md#prop-host-rx-queue-dropped)               | Get                        | `CAP_HOST_RX_QUEUE`
104  | [`PROP_HOST_MUTED_GROUPS`](ulcp-host.md#prop-host-muted-groups)                       | Get, Set, Insert, Remove   | `CAP_HOST_RX_QUEUE`
105  | [`PROP_HOST_MUTED_PEERS`](ulcp-host.md#prop-host-muted-peers)                         | Get, Set, Insert, Remove   | `CAP_HOST_RX_QUEUE`
113  | [`STR_PHY_RAW`](ulcp-transport.md#str-radio-raw)                                      | Send, Recv                 | —
114  | [`STR_NODE_MSG`](ulcp-node-messaging.md#str-node-msg)                                 | Send, Recv                 | `CAP_NODE_MSG`
4820 | [`PROP_PHY_DUTY_NOW`](ulcp-radio.md#prop-phy-duty-now)                                | Get                        | `CAP_PHY_DUTY_LIMIT`
4821 | [`PROP_PHY_RX_DUTY`](ulcp-radio.md#prop-phy-rx-duty)                                  | Get                        | `CAP_STATS`, `CAP_REPEATER`
4822 | [`PROP_PHY_DUTY_LIMIT`](ulcp-radio.md#prop-phy-duty-limit)                            | Get, Set                   | `CAP_PHY_DUTY_LIMIT`
4823 | [`PROP_PHY_RX_GAINS`](ulcp-radio.md#prop-phy-rx-gains)                                | Get                        | —
4832 | [`PROP_STAT_TX_PACKETS`](ulcp-radio.md#prop-stat-tx-packets)                          | Get, Set                   | `CAP_STATS`
4833 | [`PROP_STAT_TX_CHANNEL_BUSY`](ulcp-radio.md#prop-stat-tx-channel-busy)                | Get, Set                   | `CAP_STATS`
4834 | [`PROP_STAT_RX_PACKETS`](ulcp-radio.md#prop-stat-rx-packets)                          | Get, Set                   | `CAP_STATS`
4835 | [`PROP_STAT_RX_BAD_CRC`](ulcp-radio.md#prop-stat-rx-bad-crc)                          | Get, Set                   | `CAP_STATS`
4836 | [`PROP_STAT_RX_NON_UMSH`](ulcp-radio.md#prop-stat-rx-non-umsh)                        | Get, Set                   | `CAP_STATS`
4837 | [`PROP_STAT_RX_ACCEPTED`](ulcp-radio.md#prop-stat-rx-accepted)                        | Get, Set                   | `CAP_STATS`, `CAP_REPEATER`
4838 | [`PROP_STAT_FORWARDED`](ulcp-radio.md#prop-stat-forwarded)                            | Get, Set                   | `CAP_STATS`, `CAP_REPEATER`
4839 | [`PROP_STAT_FORWARD_DROPPED`](ulcp-radio.md#prop-stat-forward-dropped)                | Get, Set                   | `CAP_STATS`, `CAP_REPEATER`
4840 | [`PROP_STAT_FORWARD_CANCELLED`](ulcp-radio.md#prop-stat-forward-cancelled)            | Get, Set                   | `CAP_STATS`, `CAP_REPEATER`
4841 | [`PROP_STAT_MESHCORE_SEEN`](ulcp-radio.md#prop-stat-meshcore-seen)                    | Get, Set                   | `CAP_STATS`, `CAP_MESHCORE_FORWARDER`
4842 | [`PROP_STAT_MESHCORE_FORWARDED_ROUTED`](ulcp-radio.md#prop-stat-meshcore-forwarded-routed) | Get, Set              | `CAP_STATS`, `CAP_MESHCORE_FORWARDER`
4843 | [`PROP_STAT_MESHCORE_FORWARDED_FLOOD`](ulcp-radio.md#prop-stat-meshcore-forwarded-flood) | Get, Set                | `CAP_STATS`, `CAP_MESHCORE_FORWARDER`
4844 | [`PROP_STAT_MESHCORE_DECLINED`](ulcp-radio.md#prop-stat-meshcore-declined)            | Get, Set                   | `CAP_STATS`, `CAP_MESHCORE_FORWARDER`
4845 | [`PROP_STAT_LAN_RX`](ulcp-ip-multicast.md#counters)                                     | Get, Set                   | `CAP_STATS`, `CAP_LAN_BEARER`, `CAP_REPEATER`
4846 | [`PROP_STAT_LAN_RX_LIMITED`](ulcp-ip-multicast.md#counters)                             | Get, Set                   | `CAP_STATS`, `CAP_LAN_BEARER`, `CAP_REPEATER`
4847 | [`PROP_STAT_LAN_RX_MALFORMED`](ulcp-ip-multicast.md#counters)                           | Get, Set                   | `CAP_STATS`, `CAP_LAN_BEARER`, `CAP_REPEATER`
4848 | [`PROP_STAT_LAN_EXPORTED`](ulcp-ip-multicast.md#counters)                               | Get, Set                   | `CAP_STATS`, `CAP_LAN_BEARER`, `CAP_REPEATER`
4849 | [`PROP_STAT_LAN_EXPORT_DROPPED`](ulcp-ip-multicast.md#counters)                         | Get, Set                   | `CAP_STATS`, `CAP_LAN_BEARER`, `CAP_REPEATER`
4850 | [`PROP_STAT_RX_OWN_HINT`](ulcp-radio.md#prop-stat-rx-own-hint)                        | Get, Set                   | `CAP_STATS`, `CAP_REPEATER`
4851 | [`PROP_STAT_RADIO_RESETS`](ulcp-radio.md#prop-stat-radio-resets)                      | Get, Set                   | `CAP_STATS`
4852 | [`PROP_STAT_HOST_RX_DROPPED`](ulcp-radio.md#prop-stat-host-rx-dropped)                | Get, Set                   | `CAP_STATS`
4853 | [`PROP_STAT_HOST_OUT_DROPPED`](ulcp-radio.md#prop-stat-host-out-dropped)              | Get, Set                   | `CAP_STATS`
4854 | [`PROP_MAC_REPEATERS_HEARD`](ulcp-radio.md#prop-mac-repeaters-heard)                  | Get                        | `CAP_STATS`, `CAP_REPEATER`
4864 | [`PROP_BLE_PAIRING_PIN`](ulcp-ble.md#prop-ble-pairing-pin)                            | Set                        | BLE transport
4865 | [`PROP_DEV_ADMINS`](app-node-management.md#prop-dev-admins)                           | Get, Set, Insert, Remove   | `CAP_ADMIN`
4866 | [`PROP_TIME`](ulcp-device.md#prop-time)                                               | Get, Set, Is               | `CAP_TIME`
4868 | [`PROP_GNSS_IDENT_UPDATE`](ulcp-device.md#prop-gnss-ident-update)                     | Get, Set                   | `CAP_GNSS`
4869 | [`PROP_GNSS_IDENT_PRECISION`](ulcp-device.md#prop-gnss-ident-precision)               | Get, Set                   | `CAP_GNSS`
4870 | [`PROP_GNSS_TIME_TRUST`](ulcp-device.md#prop-gnss-time-trust)                         | Get, Set, Is               | `CAP_GNSS`
4871 | [`PROP_BLE_ENABLED`](ulcp-ble.md#prop-ble-enabled)                                    | Get, Set, Is               | `CAP_BLE`
4872 | [`PROP_BLE_BOND_COUNT`](ulcp-ble.md#prop-ble-bond-count)                              | Get, Set, Is               | `CAP_BLE`
4873 | [`PROP_BLE_LINK`](ulcp-ble.md#prop-ble-link)                                          | Get, Is                    | `CAP_BLE`
4874 | [`PROP_BLE_PAIRING`](ulcp-ble.md#prop-ble-pairing)                                    | Get, Set, Is               | `CAP_BLE`
4875 | [`PROP_DISPLAY_MOTION_WAKE_ENABLED`](ulcp-device.md#prop-display-motion-wake-enabled) | Get, Set, Is | `CAP_DISPLAY_MOTION_WAKE`
4876 | [`PROP_TEMPERATURE_NAMES`](ulcp-device.md#prop-temperature-names) | Get | `CAP_TEMPERATURE`
4877 | [`PROP_DISPLAY_BRIGHTNESS`](ulcp-device.md#prop-display-brightness)                   | Get, Set, Is               | —
4878 | [`PROP_KEYBOARD_LIGHT`](ulcp-device.md#prop-keyboard-light)                           | Get, Set, Is               | —
4879 | [`PROP_KEYBOARD_AIDS`](ulcp-device.md#prop-keyboard-aids)                             | Get, Set, Is               | —
4880 | [`PROP_WIFI_ENABLED`](ulcp-wifi.md#prop-wifi-enabled)                                 | Get, Set, Is               | `CAP_WIFI`
4881 | [`PROP_WIFI_NETWORKS`](ulcp-wifi.md#prop-wifi-networks)                               | Get, Set, Insert, Remove   | `CAP_WIFI`
4882 | [`PROP_WIFI_NETWORK`](ulcp-wifi.md#prop-wifi-network)                                 | Get, Set, Is               | `CAP_WIFI`
4883 | [`PROP_WIFI_SCANNING`](ulcp-wifi.md#prop-wifi-scanning)                               | Get, Set, Is               | `CAP_WIFI_SCAN`
4884 | [`PROP_WIFI_SCAN_RESULTS`](ulcp-wifi.md#prop-wifi-scan-results)                       | Get, Is, Inserted          | `CAP_WIFI_SCAN`
4885 | [`PROP_WIFI_LINK`](ulcp-wifi.md#prop-wifi-link)                                       | Get, Is                    | `CAP_WIFI`
4886 | [`PROP_WIFI_RSSI`](ulcp-wifi.md#prop-wifi-rssi)                                       | Get                        | `CAP_WIFI`
4887 | [`PROP_WIFI_MAC`](ulcp-wifi.md#prop-wifi-mac)                                         | Get                        | `CAP_WIFI`
4888 | [`PROP_TZ_RULE`](ulcp-device.md#prop-tz-rule)                                         | Get, Set, Is               | `CAP_TIME`
4889 | [`PROP_TIME_24H`](ulcp-device.md#prop-time-24h)                                       | Get, Set, Is               | `CAP_TIME`
4890 | [`PROP_DISPLAY_TIMEOUT`](ulcp-device.md#prop-display-timeout)                         | Get, Set, Is               | —
4891 | [`PROP_SOUND_ENABLED`](ulcp-device.md#prop-sound-enabled)                             | Get, Set, Is               | —
4892 | [`PROP_SOUND_VOLUME`](ulcp-device.md#prop-sound-volume)                               | Get, Set, Is               | —
4893 | [`PROP_SETUP_COMPLETE`](ulcp-device.md#prop-setup-complete)                           | Get, Set, Is               | —
4894 | [`PROP_TEST_MESSAGE_ALERTS`](ulcp-device.md#prop-test-message-alerts)                 | Get, Set, Is               | —
4895 | [`PROP_DIRECTIONS_ENABLED`](ulcp-device.md#prop-directions-enabled)                   | Get, Set, Is               | —
4896 | [`PROP_IPV4_STATE`](ulcp-ip.md#prop-ipv4-state)                                       | Get, Is                    | `CAP_IPV4`
4897 | [`PROP_IPV4_CONFIG`](ulcp-ip.md#prop-ipv4-config)                                     | Get, Set                   | `CAP_IPV4`
4898 | [`PROP_IPV4_ADDRESS`](ulcp-ip.md#prop-ipv4-address)                                   | Get, Is                    | `CAP_IPV4`
4899 | [`PROP_IPV6_STATE`](ulcp-ip.md#prop-ipv6-state)                                       | Get, Is                    | `CAP_IPV6`
4900 | [`PROP_IPV6_CONFIG`](ulcp-ip.md#prop-ipv6-config)                                     | Get, Set                   | `CAP_IPV6`
4901 | [`PROP_IPV6_ADDRESSES`](ulcp-ip.md#prop-ipv6-addresses)                               | Get, Is                    | `CAP_IPV6`
4902 | [`PROP_IP_DNS`](ulcp-ip.md#prop-ip-dns)                                               | Get, Set, Insert, Remove   | `CAP_IPV4` or `CAP_IPV6`
4903 | [`PROP_IP_RESOLVERS`](ulcp-ip.md#prop-ip-resolvers)                                   | Get, Is                    | `CAP_IPV4` or `CAP_IPV6`
4904 | [`PROP_KEYBOARD_REPEAT_DELAY`](ulcp-device.md#prop-keyboard-repeat-delay)             | Get, Set, Is               | —
4905 | [`PROP_KEYBOARD_REPEAT_INTERVAL`](ulcp-device.md#prop-keyboard-repeat-interval)       | Get, Set, Is               | —
4906 | [`PROP_REFUSE_STRANGERS`](ulcp-device.md#prop-refuse-strangers)                       | Get, Set, Is               | —
4907 | [`PROP_LIMITS`](ulcp-device.md#prop-limits)                                           | Get, Set, Is               | `CAP_LIMITS`
4908 | [`PROP_LIMITS_PIN`](ulcp-device.md#prop-limits-pin)                                   | Set                        | `CAP_LIMITS`
4909 | [`PROP_BLE_ADDRESS`](ulcp-ble.md#prop-ble-address)                                     | Get                        | `CAP_BLE`
4912 | [`PROP_WIFI_AP_ENABLED`](ulcp-wifi.md#prop-wifi-ap-enabled)                           | Get, Set, Is               | `CAP_WIFI_AP`
4913 | [`PROP_WIFI_AP_CONFIG`](ulcp-wifi.md#prop-wifi-ap-config)                             | Get, Set                   | `CAP_WIFI_AP`
4914 | [`PROP_WIFI_AP_STATE`](ulcp-wifi.md#prop-wifi-ap-state)                               | Get, Is                    | `CAP_WIFI_AP`
4915 | [`PROP_WIFI_AP_CLIENTS`](ulcp-wifi.md#prop-wifi-ap-clients)                           | Get, Is, Inserted, Removed | `CAP_WIFI_AP`
4928 | [`PROP_BRIDGE_ENABLED`](ulcp-bridge.md#prop-bridge-enabled) | Get, Set | `CAP_BRIDGE_CLIENT`
4929 | [`PROP_BRIDGE_HOST`](ulcp-bridge.md#prop-bridge-host) | Get, Set | `CAP_BRIDGE_CLIENT`
4930 | [`PROP_BRIDGE_PORT`](ulcp-bridge.md#prop-bridge-port) | Get, Set | `CAP_BRIDGE_CLIENT`
4931 | [`PROP_BRIDGE_SERVER_KEY`](ulcp-bridge.md#prop-bridge-server-key) | Get, Set | `CAP_BRIDGE_CLIENT`
4932 | [`PROP_BRIDGE_LINK`](ulcp-bridge.md#prop-bridge-link) | Get, Is | `CAP_BRIDGE_CLIENT`
4944 | [`PROP_BATTERY_CURRENT`](ulcp-device.md#prop-battery-current) | Get, Is | Optional with `CAP_BATTERY`
4945 | [`PROP_BATTERY_REMAINING_CAPACITY`](ulcp-device.md#prop-battery-remaining-capacity) | Get, Is | Optional with `CAP_BATTERY`
4946 | [`PROP_BATTERY_FULL_CAPACITY`](ulcp-device.md#prop-battery-full-capacity) | Get, Is | Optional with `CAP_BATTERY`
4947 | [`PROP_BATTERY_DESIGN_CAPACITY`](ulcp-device.md#prop-battery-design-capacity) | Get, Is | Optional with `CAP_BATTERY`
4948 | [`PROP_BATTERY_EXT_POWER_PRESENT`](ulcp-device.md#prop-battery-ext-power-present) | Get, Is | Optional with `CAP_BATTERY`
4949 | [`PROP_BATTERY_PRESENT`](ulcp-device.md#prop-battery-present) | Get, Is | Optional with `CAP_BATTERY`
4950 | [`PROP_BATTERY_GAUGE_FULL`](ulcp-device.md#prop-battery-gauge-full) | Get, Is | Optional with `CAP_BATTERY`
4951 | [`PROP_BATTERY_GAUGE_INITIALIZED`](ulcp-device.md#prop-battery-gauge-initialized) | Get, Is | Optional with `CAP_BATTERY`
4952 | [`PROP_BATTERY_GAUGE_SMOOTHING`](ulcp-device.md#prop-battery-gauge-smoothing) | Get, Is | Optional with `CAP_BATTERY`
4953 | [`PROP_BATTERY_CHARGE_VOLTAGE_REQUEST`](ulcp-device.md#prop-battery-charge-voltage-request) | Get, Is | Optional with `CAP_BATTERY`
4954 | [`PROP_BATTERY_GAUGE_FORMAT`](ulcp-device.md#prop-battery-gauge-format) | Get, Is | Optional with `CAP_BATTERY`
4955 | [`PROP_BATTERY_GAUGE_STATUS`](ulcp-device.md#prop-battery-gauge-status) | Get, Is | Optional with `CAP_BATTERY`
4956 | [`PROP_BATTERY_GAUGE_OPERATION_STATUS`](ulcp-device.md#prop-battery-gauge-operation-status) | Get, Is | Optional with `CAP_BATTERY`
4957 | [`PROP_BATTERY_GAUGE_CONFIG`](ulcp-device.md#prop-battery-gauge-config) | Get, Is | Optional with `CAP_BATTERY`; explicit configuration inspection
4958 | [`PROP_BATTERY_GAUGE_TELEMETRY`](ulcp-device.md#prop-battery-gauge-telemetry) | Get, Is | Optional with `CAP_BATTERY`; live counters, temperatures, and estimates
4960 | [`PROP_I2C_BUSES`](ulcp-i2c.md#prop-i2c-buses) | Get, Is | `CAP_I2C`
4961 | [`PROP_I2C_DEVICES`](ulcp-i2c.md#prop-i2c-devices) | Get, Is | `CAP_I2C`
4976 | [`PROP_MESHCORE_FORWARDING_ENABLED`](ulcp-device.md#prop-meshcore-forwarding-enabled) | Get, Set | `CAP_MESHCORE_FORWARDER`
4977 | [`PROP_MESHCORE_REGION_POLICY`](ulcp-device.md#prop-meshcore-region-policy) | Get, Set | `CAP_MESHCORE_FORWARDER`
4978 | [`PROP_MESHCORE_REGIONS`](ulcp-device.md#prop-meshcore-regions) | Get, Set, Insert, Remove | `CAP_MESHCORE_FORWARDER`
4992 | [`PROP_LAN_BEARER_ENABLED`](ulcp-ip-multicast.md#prop-lan-bearer-enabled) | Get, Set | `CAP_LAN_BEARER`, `CAP_REPEATER`
4993 | [`PROP_LAN_BEARER_GROUP`](ulcp-ip-multicast.md#prop-lan-bearer-group) | Get, Set | `CAP_LAN_BEARER`
4994 | [`PROP_LAN_BEARER_INGRESS_LIMIT`](ulcp-ip-multicast.md#prop-lan-bearer-ingress-limit) | Get, Set | `CAP_LAN_BEARER`, `CAP_REPEATER`
4995 | [`PROP_LAN_BEARER_STATE`](ulcp-ip-multicast.md#prop-lan-bearer-state) | Get, Is | `CAP_LAN_BEARER`
5008 | [`PROP_NODE_MSG_TYPES`](ulcp-node-messaging.md#prop-node-msg-types) | Get, Set, Insert, Remove | `CAP_NODE_MSG`
5009 | [`PROP_NODE_MSG_MTU`](ulcp-node-messaging.md#prop-node-msg-mtu) | Get | `CAP_NODE_MSG`
5010 | [`PROP_UART_WINDOW`](ulcp-core.md#prop-uart-window) | Get, Set | UART link

## Capabilities

Advertised through [`PROP_CAPS`](ulcp-core.md#prop-caps); the allocation
is in [Capabilities](ulcp-core.md#capabilities).

Code | Name                      | Defined in
-----|---------------------------|------------
8    | `CAP_WRITABLE_RAW_STREAM` | [Frame Transport](ulcp-transport.md#capabilities)
16   | `CAP_PHY_DUTY_LIMIT`      | [Radio Control](ulcp-radio.md#capabilities)
32   | `CAP_HOST_FILTER`         | [Tethered Host Services](ulcp-host.md#capabilities)
33   | `CAP_HOST_RX_QUEUE`       | [Tethered Host Services](ulcp-host.md#capabilities)
34   | `CAP_HOST_KEYS`           | [Tethered Host Services](ulcp-host.md#capabilities)
35   | `CAP_HOST_AUTO_ACK`       | [Tethered Host Services](ulcp-host.md#capabilities)
36   | `CAP_SAVE`                | [Saved State](ulcp-saved-state.md#capabilities)
37   | `CAP_DEV_IDENTITY`        | [Device Domain](ulcp-device.md#capabilities)
38   | `CAP_DEV_NAME`            | [Device Domain](ulcp-device.md#capabilities)
39   | `CAP_BATTERY`             | [Device Domain](ulcp-device.md#capabilities)
40   | `CAP_REPEATER`            | [Device Domain](ulcp-device.md#capabilities)
41   | `CAP_IDENT`               | [Device Domain](ulcp-device.md#capabilities)
42   | `CAP_ALERT`               | [Device Domain](ulcp-device.md#capabilities)
43   | `CAP_ADMIN`               | [Node Management](app-node-management.md#capabilities)
44   | `CAP_TIME`                | [Device Domain](ulcp-device.md#capabilities)
45   | `CAP_GNSS`                | [Device Domain](ulcp-device.md#capabilities)
46   | `CAP_ADVERT`              | [Device Domain](ulcp-device.md#capabilities)
47   | `CAP_ILLUMINANCE`         | [Device Domain](ulcp-device.md#capabilities)
48   | `CAP_MAC_BACKHAUL`        | [Tethered Host Services](ulcp-host.md#capabilities)
49   | `CAP_CMD_MULTI`           | [Framing and Common Semantics](ulcp-core.md#cmd-prop-multi-get)
50   | `CAP_BLE`                 | [BLE Binding](ulcp-ble.md#capabilities)
51   | `CAP_REBOOT`              | [Framing and Common Semantics](ulcp-core.md#cmd-reboot)
52   | `CAP_STATS`               | [Radio Control](ulcp-radio.md#capabilities)
53   | `CAP_WIFI_SCAN`           | [Wi-Fi](ulcp-wifi.md#capabilities)
54   | `CAP_WIFI`                | [Wi-Fi](ulcp-wifi.md#capabilities)
55   | `CAP_IPV4`                | [IP Connectivity](ulcp-ip.md#capabilities)
56   | `CAP_IPV6`                | [IP Connectivity](ulcp-ip.md#capabilities)
57   | `CAP_WIFI_AP`             | [Wi-Fi](ulcp-wifi.md#capabilities)
58   | `CAP_BRIDGE_CLIENT`       | [Bridge Client](ulcp-bridge.md#capabilities)
59   | `CAP_DISPLAY_MOTION_WAKE` | [Device Services](ulcp-device.md#display-motion-wake)
60   | `CAP_I2C`                 | [I2C Bus Access](ulcp-i2c.md#capabilities)
61   | `CAP_TEMPERATURE` | [Device Domain](ulcp-device.md#capabilities)
62   | `CAP_MESHCORE_FORWARDER`  | [Device Domain](ulcp-device.md#capabilities)
63   | `CAP_LAN_BEARER`          | [IP Multicast](ulcp-ip-multicast.md#capabilities)
64   | `CAP_LIMITS`              | [Device Domain](ulcp-device.md#capabilities)
67   | `CAP_NODE_MSG`            | [Node Messaging](ulcp-node-messaging.md#capabilities)
515  | `CAP_PHY_LORA`            | [Radio Control](ulcp-radio.md#capabilities)

## Status Codes

Defined in [Status Codes](ulcp-core.md#status-codes).

Id | Name                      | Id | Name
---|---------------------------|----|------
0  | `STATUS_OK`               | 13 | `STATUS_PROP_NOT_FOUND`
1  | `STATUS_FAILURE`          | 18 | `STATUS_CCA_FAILURE`
2  | `STATUS_UNIMPLEMENTED`    | 19 | `STATUS_ALREADY`
3  | `STATUS_INVALID_ARGUMENT` | 20 | `STATUS_ITEM_NOT_FOUND`
4  | `STATUS_INVALID_STATE`    | 21 | `STATUS_CURSOR_INVALID`
5  | `STATUS_INVALID_COMMAND`  | 22 | `STATUS_NOT_PERMITTED`
7  | `STATUS_INTERNAL_ERROR`   | 23 | `STATUS_GROUP_NOT_FOUND`
9  | `STATUS_PARSE_ERROR`      | 24 | `STATUS_NO_DEVICE`
10 | `STATUS_IN_PROGRESS`      | 25 | `STATUS_NACK`
11 | `STATUS_NOMEM`            | 26 | `STATUS_BUS_ERROR`
12 | `STATUS_BUSY`             | 27 | `STATUS_NO_ACK`
   |                           | 32 | `STATUS_DUTY_LIMIT`

## Reset Codes

Defined in [Reset Codes](ulcp-core.md#reset-codes); the range 112–127 is
reserved for them.

Id  | Name                    | Id  | Name
----|-------------------------|-----|------
112 | `STATUS_RESET_POWER_ON` | 117 | `STATUS_RESET_ASSERT`
113 | `STATUS_RESET_EXTERNAL` | 118 | `STATUS_RESET_OTHER`
114 | `STATUS_RESET_SOFTWARE` | 119 | `STATUS_RESET_UNKNOWN`
115 | `STATUS_RESET_RESTORED` | 120 | `STATUS_RESET_WATCHDOG`
116 | `STATUS_RESET_CRASH`    | 121 | `STATUS_RESET_BROWNOUT`

## Enumerated Values

The value enumerations carried inside properties and stream metadata.

Enumeration | Values | Defined in
---|---|---
`PROP_SAVED` | 0 none, 1 current, 2 fallback, 3 unreadable, 4 partial | [`PROP_SAVED`](ulcp-saved-state.md#prop-saved)
Filter types | 0 `FILTER_DEST_HINT`, 1 `FILTER_GROUP_HINT`, 2 `FILTER_PKT_TYPE` | [`PROP_HOST_RX_FILTERS`](ulcp-host.md#prop-host-rx-filters)
Charge states | 0 discharging, 1 charging, 2 charged, 3 not charging | [`PROP_BATTERY`](ulcp-device.md#prop-battery)
Alert states | 0 `ALERT_NONE`, 1 `ALERT_LOCATE` | [`PROP_ALERT`](ulcp-device.md#prop-alert)
Keyboard aids | bit 0 `KEYBOARD_AID_CAPITALIZE`, bit 1 `KEYBOARD_AID_PERIOD` | [`PROP_KEYBOARD_AIDS`](ulcp-device.md#prop-keyboard-aids)
Directions | bit 0 `DIRECTION_UP`, bit 1 `DIRECTION_DOWN`, bit 2 `DIRECTION_LEFT`, bit 3 `DIRECTION_RIGHT` | [`PROP_DIRECTIONS_ENABLED`](ulcp-device.md#prop-directions-enabled)
Fix quality | 0 none, 1 two-dimensional, 2 three-dimensional | [`PROP_GNSS_FIX`](ulcp-device.md#prop-gnss-fix)
Repeater modes | 0 off, 1 on, 2 adaptive | [`PROP_MAC_REPEATER_MODE`](ulcp-device.md#prop-mac-repeater-mode)
Repeater states | 0 off, 1 forwarding, 2 standby, 3 engaged, 4 withheld | [`PROP_MAC_REPEATER_STATE`](ulcp-device.md#prop-mac-repeater-state)
MeshCore region policies | 0 open, 1 scoped only, 2 ignore | [`PROP_MESHCORE_REGION_POLICY`](ulcp-device.md#prop-meshcore-region-policy)
Transmit flags | bit 0 `TX_FLAG_NOCCA`, bit 1 `TX_FLAG_NODUTY`, bit 2 `TX_FLAG_NOCCA_UNTIL` | [`STR_PHY_RAW`](ulcp-transport.md#str-radio-raw)
Receive flags | bit 0 `RX_FLAG_BUFFERED`, bit 1 `RX_FLAG_ACKED`, bit 2 `RX_FLAG_SELF_TX` | [Extended Recv Metadata](ulcp-transport.md#buffered-metadata)
Session end reasons | 0 frame lost, 1 owed frame discarded | [`CMD_SESSION_DID_END`](ulcp-core.md#cmd-session-did-end)
Node message kinds | 0 unicast, 1 broadcast, 2 group unicast, 3 multicast | [`STR_NODE_MSG`](ulcp-node-messaging.md#send-metadata)
Node message send flags | bit 0 `TX_FLAG_ACK`, bit 1 `TX_FLAG_FULL_SOURCE`, bit 2 `TX_FLAG_SIGNED` | [`STR_NODE_MSG`](ulcp-node-messaging.md#send-metadata)
Node message send options | 1 `TX_OPT_FLOOD_HOPS`, 2 `TX_OPT_SOURCE_ROUTE`, 3 `TX_OPT_TX_POWER` | [`STR_NODE_MSG`](ulcp-node-messaging.md#send-metadata)
Node message receive flags | bit 0 `RX_FLAG_SRC_KEY`, bit 1 `RX_FLAG_SENDER_AUTH`, bit 2 `RX_FLAG_ACKED`, bit 3 `RX_FLAG_GAP`, bit 4 `RX_FLAG_REDELIVERED` | [`STR_NODE_MSG`](ulcp-node-messaging.md#recv-metadata)
Node message receive options | 1 `RX_OPT_RSSI`, 2 `RX_OPT_SNR`, 3 `RX_OPT_TRACE` | [`STR_NODE_MSG`](ulcp-node-messaging.md#recv-metadata)
Wi-Fi security modes | 0 `WIFI_SEC_OPEN`, 1 `WIFI_SEC_OWE`, 2 `WIFI_SEC_WPA2`, 3 `WIFI_SEC_WPA3`, 4 `WIFI_SEC_WPA`, 5 `WIFI_SEC_WEP`, 6 `WIFI_SEC_WPA2_ENT`, 7 `WIFI_SEC_WPA3_ENT`, 8 `WIFI_SEC_WPA3_ENT_192` | [`PROP_WIFI_NETWORKS`](ulcp-wifi.md#prop-wifi-networks)
Wi-Fi link states | 0 `WIFI_LINK_DOWN`, 1 `WIFI_LINK_CONNECTING`, 2 `WIFI_LINK_UP` | [`PROP_WIFI_LINK`](ulcp-wifi.md#prop-wifi-link)
Wi-Fi link reasons | 0 `WIFI_REASON_NONE`, 1 `WIFI_REASON_NOT_FOUND`, 2 `WIFI_REASON_AUTH`, 3 `WIFI_REASON_REJECTED`, 4 `WIFI_REASON_LOST`, 5 `WIFI_REASON_OTHER` | [`PROP_WIFI_LINK`](ulcp-wifi.md#prop-wifi-link)
Access point states | 0 `WIFI_AP_DOWN`, 1 `WIFI_AP_UP` | [`PROP_WIFI_AP_STATE`](ulcp-wifi.md#prop-wifi-ap-state)
IP family states | 0 `IP_DISABLED`, 1 `IP_NO_LINK`, 2 `IP_WAITING`, 3 `IP_READY`, 4 `IP_CONFLICT` | [`PROP_IPV4_STATE`](ulcp-ip.md#prop-ipv4-state)
IP configuration methods | 0 `IP_METHOD_DISABLED`, 1 `IP_METHOD_AUTO`, 2 `IP_METHOD_STATIC` | [`PROP_IPV4_CONFIG`](ulcp-ip.md#prop-ipv4-config)
IPv6 address item kinds | 0 `IPV6_ADDRESS`, 1 `IPV6_ROUTER` | [`PROP_IPV6_ADDRESSES`](ulcp-ip.md#prop-ipv6-addresses)
