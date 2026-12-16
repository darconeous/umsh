-- v38: the node a device is a companion radio for, and how far its
-- Bluetooth has got, as PROP_HOST_KEY and PROP_BLE_LINK last read with the
-- card. A card kept from before holds neither.

ALTER TABLE node_mgmt_card ADD COLUMN host_key BLOB;
ALTER TABLE node_mgmt_card ADD COLUMN ble_link INTEGER;
