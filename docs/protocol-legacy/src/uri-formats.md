# URI Formats

UMSH defines URI forms for nodes, groups, and CoAP resources.

## Node URIs

Nodes are identified by their 32-byte public key encoded in Base58.

Example:

```text
umsh:n:HJC9DJaaQEn88tAzbMM7BrYbsepNEB69RK1gZiKEYCPp
```

Node identity information may optionally be appended after a colon, encoded in a suitable representation of the identity structure and optional signature.

Example:

```text
umsh:n:HJC9DJaaQEn88tAzbMM7BrYbsepNEB69RK1gZiKEYCPp:Rgx5U993cN52iHc9rPEFPpLTB66o2JLaDvSpCxmhPdReNd3QtrYcyrACdWV89L1xfZPJz4rZGeHX9BypGtDDYJXbDrWKJZixp9A8d3qcDNFq
```

This allows a node identity bundle to be embedded in a QR code.

## Group URIs

Internally, groups are identified by a 32-byte shared key.

Example direct-key URI:

```text
umsh:gk:5BFn8YGKJ6pZR4qV3tW7mNhDrXsCxEaL9kUv2wAjT8bP
```

Additional metadata may be attached as URI parameters:

```text
umsh:gk:5BFn8YGKJ6pZR4qV3tW7mNhDrXsCxEaL9kUv2wAjT8bP?n=MyPrivateGroup;mh=6;r=Eugene
```

Where, for example:

- `n` = group name
- `mh` = recommended maximum flood hops
- `r` = recommended region

A group may also be identified by a string from which the group key is derived:

```text
umsh:gs:public
```

The name that follows `umsh:gs:` is canonicalized before key derivation: it is percent-decoded, required to be ASCII, and folded to lowercase (see [Public Groups](groups.md#public-groups)). Because of the fold, `umsh:gs:public`, `umsh:gs:Public`, and `umsh:gs:PUBLIC` all identify the same group.

A parser also accepts `cs` as `gs` and `ck` as `gk`. These spellings are deprecated; a sender **MUST NOT** write them.

## CoAP-over-UMSH URIs

CoAP resources on a node use the `coap-umsh` scheme, with the node public key as the authority component.

Example:

```text
coap-umsh://HJC9DJaaQEn88tAzbMM7BrYbsepNEB69RK1gZiKEYCPp/data/1
```
