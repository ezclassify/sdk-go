package ezclassify_test

import (
	"context"
	"fmt"
	"log"

	"github.com/ezclassify/sdk-go"
)

// These examples have no Output comment (each ends with a Prints line that
// states the result against the developer runtime): they compile with the package but do
// not run under go test, because they need a running EzClassify runtime. Start
// the free developer runtime first:
//
//	docker run --rm -p 3000:8080 ghcr.io/ezclassify/developer-runtime

func ExampleContextScheme_Validate() {
	ctx := context.Background()
	cx := ezclassify.Connect("http://localhost:3000", "capco-demo", "1.0.0")

	input := "SECRET//NOFORN"
	read, err := cx.Scheme.Validate(ctx, ezclassify.ContextSchemeValidateRequest{Marking: &input})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(read.Result.Rendered, read.Result.Valid)
	// Prints: SECRET//NOFORN true
}

func ExampleContextScheme_Aggregate() {
	ctx := context.Background()
	cx := ezclassify.Connect("http://localhost:3000", "capco-demo", "1.0.0")

	parts := []string{
		"SECRET//REL TO USA, GBR, CAN",
		"CONFIDENTIAL//REL TO USA, GBR",
		"UNCLASSIFIED",
	}
	overall, err := cx.Scheme.Aggregate(ctx, ezclassify.ContextSchemeAggregateRequest{Markings: &parts})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(overall.Result.Rendered)
	// Prints: SECRET//REL TO USA, GBR
}

func ExampleContextAccess_Check() {
	ctx := context.Background()
	cx := ezclassify.Connect("http://localhost:3000", "capco-demo", "1.0.0")

	marking := "SECRET//NOFORN"
	dec, err := cx.Access.Check(ctx, ezclassify.ContextAccessCheckRequest{
		Marking:        &marking,
		UserAttributes: map[string]interface{}{"clearance": "SECRET", "nationality": "GBR"},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("granted:", dec.Result.Granted)
	// Prints: granted: false
	// The demo NOFORN rule requires a USA nationality claim.
}
