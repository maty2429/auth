// Package middleware contiene los middlewares HTTP del auth-service.
package middleware

import "net/http"

// Middleware es una función que envuelve un http.Handler.
type Middleware func(http.Handler) http.Handler

// Chain aplica los middlewares en orden (el primero de la lista es el más externo).
// Uso: Chain(handler, recover, logging, auth) → recover(logging(auth(handler)))
func Chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}
