package detect

import (
	"fmt"
	"testing"
)

// TestBarcodes: a product's barcode is never read as a card number, and card
// numbers still are, the same digits in groups too.
func TestBarcodes(t *testing.T) {
	if !ean13([]byte("4006381333931")) {
		t.Error("a real barcode isn't read as one")
	}
	finders, grouped, cards := SpanFinders(), 0, 0
	for _, country := range []string{"400", "440", "450", "460", "471", "489", "490", "499"} {
		for i := range 500 {
			code := fmt.Sprintf("%s%09d", country, i*199999)
			sum := 0
			for j, c := range code {
				sum += int(c-'0') * (1 + 2*(j%2))
			}
			code += fmt.Sprint((10 - sum%10) % 10)
			if ok, _ := cardNumber(code); ok {
				t.Fatalf("the barcode %s reads as a card number", code)
			}
			if ok, _ := cardNumber(code[:4] + " " + code[4:8] + " " + code[8:12] + " " + code[12:]); ok {
				grouped++
			}
			for d := range 10 { // the same twelve digits with each last one
				if ok, _ := cardNumber(code[:12] + fmt.Sprint(d)); ok {
					cards++
				}
			}
			for _, span := range FindSpans("EAN "+code+", in stock", finders) {
				if span.Kind == SpanCard {
					t.Fatalf("the barcode %s reads as a card number in a text", code)
				}
			}
		}
	}
	if grouped < 300 || grouped > 500 { // a tenth of the 4,000
		t.Errorf("%d of the numbers read as a card number in groups of four", grouped)
	}
	if cards < 3500 || cards > 3700 { // 4,000 end in a card's check digit, and a tenth of those in a barcode's too
		t.Errorf("%d numbers of 13 digits read as a card number", cards)
	}
	for _, card := range []string{"4539" + "5787" + "6362" + "1486", "4222" + "2222" + "2222" + "2"} { // the first passes a barcode's sum too, but has 16 digits; the second has 13, and no barcode's check digit
		if ok, _ := cardNumber(card); !ok {
			t.Errorf("%s isn't read as a card number", card)
		}
	}
}
