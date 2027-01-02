package fakeca

import (
	"cmp"
	"os"
	"path/filepath"
)

// WriteDemo makes the files for examples/zerogate-tls.json and examples/zerogate-container.json. There are
// three CAs, because each one answers another question. If one CA did all of it, the certificate of a laptop
// would also be good for the upstream, and somebody could go around the gate.
func WriteDemo(folder string) error {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	public := New("fake public CA")        // Is this really the gate? The clients ask this.
	devices := New("fake device CA")       // Is this a computer of our company? The gate asks this.
	internal := New("fake internal CA")    // Gate and upstream ask each other.
	strangers := New("somebody else's CA") // Nobody believes this one.
	return cmp.Or(                         // the first error, or nil
		os.WriteFile(filepath.Join(folder, "public-ca.pem"), public.PEM(), 0o644),
		os.WriteFile(filepath.Join(folder, "device-ca.pem"), devices.PEM(), 0o644),
		os.WriteFile(filepath.Join(folder, "internal-ca.pem"), internal.PEM(), 0o644),
		public.Save(folder, "gate", ForServer("wiki.example.com", "wiki.localhost")),
		devices.Save(folder, "laptop-7", ForClient("laptop-7")),
		devices.Save(folder, "laptop-8", ForClient("laptop-8")),
		strangers.Save(folder, "false-laptop-7", ForClient("laptop-7")),
		internal.Save(folder, "gate-to-upstream", ForClient("zerogate")),
		internal.Save(folder, "wiki", ForServer("127.0.0.1", "wiki")), // in a container, its address is "wiki"
	)
}
