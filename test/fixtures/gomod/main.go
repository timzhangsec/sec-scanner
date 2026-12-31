// Deliberately vulnerable: calls MapClaims.VerifyAudience (GO-2020-0017).
package main

import (
	"fmt"

	"github.com/dgrijalva/jwt-go"
)

func main() {
	fmt.Println(jwt.MapClaims{}.VerifyAudience("fixture", false))
}
