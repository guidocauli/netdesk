package store

// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"reflect"
	"strings"
	"unicode/utf8"
)

// sanitizeStrings ripulisce in profondità tutte le stringhe di v (puntatore):
// toglie i NUL e sostituisce l'UTF-8 non valido. I dati arrivano da apparati
// e servizi esterni; PostgreSQL rifiuta i NUL e, come MySQL, l'UTF-8 non
// valido, e una sola stringa così farebbe fallire l'intera raccolta.
func sanitizeStrings(v any) {
	walkStrings(reflect.ValueOf(v), 0)
}

func cleanString(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return s
}

func walkStrings(v reflect.Value, depth int) {
	if depth > 32 || !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			walkStrings(v.Elem(), depth+1)
		}
	case reflect.Interface:
		if v.IsNil() {
			return
		}
		e := v.Elem()
		// Un valore dentro un'interfaccia non è modificabile: se ne fa una
		// copia ripulita e la si rimette al suo posto.
		c := reflect.New(e.Type()).Elem()
		c.Set(e)
		walkStrings(c, depth+1)
		if v.CanSet() {
			v.Set(c)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() {
				walkStrings(f, depth+1)
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return // []byte: dati binari, non testo
		}
		for i := 0; i < v.Len(); i++ {
			walkStrings(v.Index(i), depth+1)
		}
	case reflect.Map:
		if v.IsNil() {
			return
		}
		iter := v.MapRange()
		type kv struct{ k, v reflect.Value }
		var fix []kv
		for iter.Next() {
			k, e := iter.Key(), iter.Value()
			nk := k
			if k.Kind() == reflect.String {
				nk = reflect.ValueOf(cleanString(k.String())).Convert(k.Type())
			}
			ne := reflect.New(e.Type()).Elem()
			ne.Set(e)
			walkStrings(ne, depth+1)
			fix = append(fix, kv{nk, ne})
			if nk.Interface() != k.Interface() {
				v.SetMapIndex(k, reflect.Value{})
			}
		}
		for _, x := range fix {
			v.SetMapIndex(x.k, x.v)
		}
	case reflect.String:
		if v.CanSet() {
			if c := cleanString(v.String()); c != v.String() {
				v.SetString(c)
			}
		}
	}
}
