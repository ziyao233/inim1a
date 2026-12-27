# inim1a

(Hopefully) small helpers for working with BambuLab A1 mini in Lan-only mode.

## inim1a-stream

A simple tool to decode video frames sent by BambuLab A1 mini to a stream of
JPEG files, which is exactly a MJPEG stream, and could be played directly. TLS
must be handled through a tunnel like `socat`.

Example usage,

```bash
socat tcp6-listen:11451 \
	openssl-connect:10.0.106.161:6000,cafile=./printer.crt,commonname="PRINTER-SN"
ACCESS_CODE=XXXXXXXX inim1a-stream localhost 11451 | \
	ffplay -f mjpeg -nofind_stream_info -
```

### The TLS Problem

In Lan-only mode, BambuLab printers encrypt the traffic with a self-signed
certificate, and set SNI to its serial number. The certificate could be obtained
from [the official BambuLab source](https://github.com/bambulab/BambuStudio/blob/9d78c04efd9d/resources/cert/printer.cer).
