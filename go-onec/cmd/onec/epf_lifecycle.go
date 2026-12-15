package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"onec"
	"onec/wire"
	"os"
)

// This inspector is offline and has no connection or credential flags.
func runEPFLifecycle(args []string, out, diagnostic io.Writer) error {
	f := flag.NewFlagSet("onec epf lifecycle", flag.ContinueOnError)
	f.SetOutput(out)
	input := f.String("elements", "", "strict JSON elements document, without the response envelope")
	f.Usage = func() {
		fmt.Fprintln(out, "Usage: onec epf lifecycle --elements elements.json\nOffline inspection of form-level event chains. No server connection or code execution.")
		printFlagGroups(f, out)
	}
	if help, err := parseCommandFlags(f, args); help || err != nil {
		return err
	}
	if *input == "" {
		return cliUsage(errors.New("lifecycle requires --elements"))
	}
	file, err := os.Open(*input)
	if err != nil {
		return errors.New("cannot open lifecycle elements file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > wire.MaxFile {
		return errors.New("lifecycle input must be a regular file no larger than 512 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(file, wire.MaxFile+1))
	if err != nil {
		return errors.New("cannot read lifecycle elements file")
	}
	if len(data) > wire.MaxFile {
		return errors.New("lifecycle input must be a regular file no larger than 512 KiB")
	}
	plan, err := onec.InspectFormLifecycle(data)
	if err != nil {
		return err
	}
	if err := writeIndentedCommandReport(out, plan); err != nil {
		return errors.New("cannot write lifecycle report")
	}
	return nil
}
