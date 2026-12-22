// Command device simulates a networked device — anything that isn't a slot
// machine: a kiosk, a cashier terminal, a sensor — as an EST client: its
// factory identity, created on the production line, then its operator
// identity, enrolled and renewed with the operator's EST server. It uses
// the generic identity profile, matching estd's "generic" vendor profile:
// the device asks for CN=<common name programmed at the factory, or its
// serial> and no OU. See internal/estclient/cli for the commands:
//
//	device factory-csr     -dir <device> -serial K-1 [-cn kiosk-1.floor] [-out req.pem]
//	vendorca sign          -dir <pki> -csr req.pem -serial K-1 -out chain.pem
//	device factory-install -dir <device> -chain chain.pem [-root <vendor-root.crt>]
//	device cacerts         -dir <device> -server https://est.example:8443 [-fingerprint <sha256>]
//	device enroll | reenroll | cacerts-update | ram-clear | status  -dir <device>
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ffbarrie/est/internal/estclient"
	"github.com/ffbarrie/est/internal/estclient/cli"
)

var program = &cli.Program{
	Name:        "device",
	Description: "a networked device",
	Open:        estclient.Open,
	IdentityFlags: func(fs *flag.FlagSet) func(*estclient.Device, string) ([]byte, error) {
		cn := fs.String("cn", "", "the common name the line programs, to be the CN of the operator certificate (default: the serial number); "+
			"it must match the common_name the vendor ships for this device")
		return func(d *estclient.Device, serial string) ([]byte, error) {
			if *cn == "" {
				return d.FactoryCSR(serial, nil)
			}
			if err := estclient.CheckCommonName(*cn); err != nil {
				return nil, err
			}
			return d.FactoryCSR(serial, map[string]string{estclient.CommonNameFile: *cn})
		}
	},
	StatusLines: func(d *estclient.Device, w io.Writer) {
		if cn, err := d.CommonName(); err == nil && cn != "" {
			fmt.Fprintf(w, "  common name:       %q\n", cn)
		} else if err == nil {
			fmt.Fprintln(w, "  common name:       (the serial number)")
		}
	},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return program.Run(args, stdin, stdout, stderr)
}
