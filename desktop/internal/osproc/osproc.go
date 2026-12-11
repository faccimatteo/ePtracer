// Package osproc holds what differs between operating systems when the app
// runs a helper process (the tracer, adb): its own process group, no console
// window on Windows, and how to interrupt it.
package osproc

import "runtime"

// LocalTracing reports whether processes of this computer can be traced:
// ePtracer is eBPF, which only the Linux kernel has. Elsewhere the app traces
// Android devices only.
func LocalTracing() bool { return runtime.GOOS == "linux" }
