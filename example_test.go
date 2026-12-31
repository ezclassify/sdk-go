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
//	docker run --rm -p 127.0.0.1:3000:8080 ghcr.io/ezclassify/dev:1.0.0-rc.0

func ExampleContextScheme_Validate() {
	ctx := context.Background()
	cx := ezclassify.Connect("http://localhost:3000", "cedar-valley", "1.0.0")

	input := "CONFIDENTIAL//FINANCIAL INFORMATION"
	read, err := cx.Scheme.Validate(ctx, ezclassify.ContextSchemeValidateRequest{Marking: &input})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(read.Result.Rendered, read.Result.Valid)
	// Prints: CONFIDENTIAL//FINANCIAL INFORMATION true
}

func ExampleContextScheme_Aggregate() {
	ctx := context.Background()
	cx := ezclassify.Connect("http://localhost:3000", "cedar-valley", "1.0.0")

	parts := []string{
		"INTERNAL//STUDENT TRANSPORTATION SERVICES",
		"CONFIDENTIAL//FINANCIAL INFORMATION",
		"PUBLIC",
	}
	overall, err := cx.Scheme.Aggregate(ctx, ezclassify.ContextSchemeAggregateRequest{Markings: &parts})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(overall.Result.Rendered)
	// Prints: CONFIDENTIAL//FINANCIAL INFORMATION
}

func ExampleContextAccess_Check() {
	ctx := context.Background()
	cx := ezclassify.Connect("http://localhost:3000", "cedar-valley", "1.0.0")

	marking := "CONFIDENTIAL//FINANCIAL INFORMATION"
	dec, err := cx.Access.Check(ctx, ezclassify.ContextAccessCheckRequest{
		Marking: &marking,
		UserAttributes: map[string]interface{}{
			"clearance":               "CONFIDENTIAL",
			"recipient_organizations": []string{"CEDAR_VALLEY_DISTRICT"},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("granted:", dec.Result.Granted)
	// Prints: granted: false
	// The reader lacks permission for financial information.
}
