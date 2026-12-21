# jmbus

A Java library that decodes wired and wireless M-Bus messages, and reads wired
meters over TCP through a level converter or a serial server.

It is a fork of [jMBus](https://www.openmuc.org/m-bus/) 3.3.0 by Fraunhofer
ISE, which had its last release in June 2020. It is not made or endorsed by
Fraunhofer ISE.

## Use

It needs Java 11 or later. It is not on Maven Central yet: run
`./gradlew publishToMavenLocal` and depend on `dev.pidue:jmbus:1.0.0-SNAPSHOT`.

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
- `linkReset` works with the broadcast addresses `0xFE` and `0xFF`.

**Added**

- The extended link layer with CI `0x8C`, and security mode 7 behind it, with
  the key derivation of EN 13757-7.
- `DataRecord`: `getScaledDecimalValue()`, `isSummerTime()` and
  `getVariableData()`.
- `VariableDataStructure`: `getCiField()`, `getVdr()`, `getTruncatedAt()` and
  `getTruncationCause()`.
- `WMBusMessage.decode` is public.

## Support

Best effort. When you report a message that is read wrongly, remember that it
holds the serial number of a meter, and never publish its AES key.

## Licence

[Mozilla Public License 2.0](LICENSE), the licence of jMBus. You may use the
library in a closed-source product. If you distribute it, you must offer the
source of its files, with your changes to them. See also [NOTICE](NOTICE).
