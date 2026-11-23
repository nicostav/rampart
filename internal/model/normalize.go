package model

import "reflect"

// Normalize walks v and replaces nil slices/maps with empty ones, so the
// marshaled JSON matches the Python output shape ([] and {} instead of null).
// Nil pointers are left alone (Python None -> null, e.g. PolRef.Bytes).
func Normalize(v any) {
	if v == nil {
		return
	}
	normalizeValue(reflect.ValueOf(v))
}

func normalizeValue(rv reflect.Value) {
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !rv.IsNil() {
			normalizeValue(rv.Elem())
		}
	case reflect.Struct:
		for i := 0; i < rv.NumField(); i++ {
			f := rv.Field(i)
			// fields tagged omitempty must stay nil when nil (Python omits the key)
			if rv.Type().Field(i).Tag.Get("omitempty") == "omitempty" {
				switch f.Kind() {
				case reflect.Slice, reflect.Map, reflect.Pointer, reflect.Interface:
					if f.IsNil() {
						continue
					}
				}
			}
			normalizeValue(f)
		}
	case reflect.Slice:
		if rv.IsNil() {
			if rv.CanSet() {
				rv.Set(reflect.MakeSlice(rv.Type(), 0, 0))
			}
			return
		}
		for i := 0; i < rv.Len(); i++ {
			normalizeValue(rv.Index(i))
		}
	case reflect.Map:
		if rv.IsNil() {
			if rv.CanSet() {
				rv.Set(reflect.MakeMap(rv.Type()))
			}
			return
		}
		for _, k := range rv.MapKeys() {
			val := rv.MapIndex(k)
			nv := reflect.New(val.Type()).Elem()
			nv.Set(val)
			normalizeValue(nv)
			rv.SetMapIndex(k, nv)
		}
	}
}
