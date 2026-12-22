// Command egm simulates a slot machine (a GSA G2S electronic gaming
// machine) as an EST client: its factory identity, created on the
// production line, then its operator identity on the casino floor. It is
// cmd/device with the G2S EGM identity profile (internal/egm): the line
// programs an EGM ID, and the machine asks for and accepts only
// CN=<EGM ID>, OU=G2S_egm. See internal/estclient/cli for the commands:
//
//	egm factory-csr     -dir <machine> -serial AG-000123 -egm-id ACM_000123 [-out req.pem]
//	vendorca sign       -dir <pki> -csr req.pem -serial AG-000123 -egm-id ACM_000123 -out chain.pem
//	egm factory-install -dir <machine> -chain chain.pem [-root <vendor-root.crt>]
//	egm cacerts         -dir <machine> -server https://est.casino.example:8443 [-fingerprint <sha256>]
//	egm enroll | reenroll | cacerts-update | ram-clear | status  -dir <machine>
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ffbarrie/est/internal/egm"
	"github.com/ffbarrie/est/internal/estclient"
	"github.com/ffbarrie/est/internal/estclient/cli"
)

var program = &cli.Program{
	Name:        "egm",
	Description: "a slot machine (GSA G2S EGM)",
	Open:        egm.Open,
	IdentityFlags: func(fs *flag.FlagSet) func(*estclient.Device, string) ([]byte, error) {
		egmID := fs.String("egm-id", "", "the machine's G2S EGM ID assigned by the line, e.g. ACM_000123 (required)")
		return func(d *estclient.Device, serial string) ([]byte, error) {
			if *egmID == "" {
				return nil, errors.New("-egm-id is required")
			}
			return egm.FactoryCSR(d, serial, *egmID)
		}
	},
	StatusLines: func(d *estclient.Device, w io.Writer) {
		if id, err := egm.EGMID(d); err == nil {
			fmt.Fprintf(w, "  EGM ID:            %q\n", id)
		}
	},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return program.Run(args, stdin, stdout, stderr)
}
