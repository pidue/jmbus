# jmbus

A Java library that decodes wired and wireless M-Bus messages, and reads wired
meters over TCP through a level converter or a serial server.

It is a fork of [jMBus](https://www.openmuc.org/m-bus/) 3.3.0 by Fraunhofer
ISE, which had its last release in June 2020. It is not made or endorsed by
Fraunhofer ISE.

## Use

It needs Java 11 or later. It is on Maven Central:

```kotlin
implementation("dev.pidue:jmbus:1.0.0")
```

Read a wired meter by its primary address:

```java
try (MBusConnection connection = MBusConnection.newTcpBuilder("192.0.2.10", 10001).build()) {
    VariableDataStructure answer = connection.read(1);
    for (DataRecord record : answer.getDataRecords()) {
        System.out.println(record.getDescription() + " " + record.getScaledDecimalValue());
    }
}
```

Decode a wireless message that a gateway received, without its CRC bytes:

```java
WMBusMessage message = WMBusMessage.decode(bytes, null, Map.of(address, key));
VariableDataStructure data = message.getVariableDataResponse();
data.decode();
```

`address` is the `SecondaryAddress` of the meter, made with
`SecondaryAddress.newFromWMBusHeader`.

If `getTruncatedAt()` is not -1, a record could not be read. The records before
it are valid, and the message holds more than you see.

## What is different from jMBus 3.3.0

The package is `dev.pidue.jmbus`, so both libraries can be used together.

**Removed**

- The drivers for USB radio dongles (Amber, IMST, RadioCrafts).
- The serial port, and with it the dependency on jrxtx.

**Fixed**

- The checksum of a wired message is checked. A damaged message is refused with
  an `IOException`.
- `getScaledDataValue()` no longer has rounding errors such as
  `247118.90000000002`.
- The date of a meter that sets the summer time bit is no longer 59 minutes
  late.
- A data record that runs past the end of the message no longer loses the
  records before it.
- The last record `0d 7f` of some meters has no length byte. It is now read as
  manufacturer specific data.
- The manufacturer specific data of a wireless message no longer loses its last
  two bytes.
- Up to 512 bytes of line idle before a message are skipped.
- A data record whose value is cut short is refused. A BCD value was filled with
  zeros the meter never sent.
- One or two bytes left at the end of a message are reported as not read.
- The records of a wired message can no longer read its checksum as data.
- The records after the encrypted blocks of a short header are read.
- The access number and the status byte behind an authentication layer (security
  mode 7) are read. The status was always 0.
- The CI field behind an authentication layer is read at its place. About one
  message in 256 was refused as if the key were wrong.
- A BCD number of variable length has two digits in a byte. Twice as many bytes
  were read.
- A compact frame (CI `0x79`) is read with the records of the last full message
  of the same device, and its two checksums are checked. The values were read
  from the wrong place.
- A message in a security mode above 7 is refused. Mode 10 and mode 16 looked
  like no encryption, and values were read out of encrypted bytes.
- A payload that begins with two fill bytes (`2F 2F`) is read without a key. The
  bytes `2F 02` were looked for.
- The encrypted extended link layer (CI `0x8D`) checks its payload checksum over
  the right bytes.
- `linkReset` works with the broadcast addresses `0xFE` and `0xFF`. It does not
  wait for an answer to `0xFF`, because no meter sends one.
- `discardReceived` throws away what arrived and was not read.
- `setTimeout` changes the timeout of an open connection.

**Added**

- The extended link layer with CI `0x8C`, and security mode 7 behind it, with
  the key derivation of EN 13757-7.
- `DataRecord`: `getScaledDecimalValue()`, `isSummerTime()` and
  `getVariableData()`.
- `VariableDataStructure`: `getCiField()`, `getVdr()`, `getTruncatedAt()` and
  `getTruncationCause()`.
- `getMessageParts()` and `getPayloadParts()`: every part of a message with its
  offset, for a program that shows how a message was read. `linkLayerParts` does
  the same for the link layer, also of a damaged message.
- `VariableDataStructure`: `decodeHeader()`, which needs no key, and
  `hasStatus()`, `getConfigurationField()`, `getSecurityMode()`,
  `getCommunicationControl()` and `isRepeated()`.
- `DataRecord`: `getOffset()`, `getDataOffset()` and `getRawData()`.
- `DecodingException.getReason()`: malformed, unsupported, key missing or key
  wrong.
- Wired messages in security mode 5: `MBusMessage.decode` takes the keys.
- `WMBusMessage.decode` is public.

## Support

Best effort. When you report a message that is read wrongly, remember that it
holds the serial number of a meter, and never publish its AES key.

## Licence

[Mozilla Public License 2.0](LICENSE), the licence of jMBus. You may use the
library in a closed-source product. If you distribute it, you must offer the
source of its files, with your changes to them. See also [NOTICE](NOTICE).
