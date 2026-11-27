//go:build linux && cgo

// NetDesk - Guido Cauli <guido.cauli@gmail.com>
//
// Compatibilità con glibc 2.34 (AlmaLinux/RHEL 9, Ubuntu 22.04, Debian 12).
// Compilando con glibc 2.38 o successiva, il codice C di GLFW usa le varianti
// C23 di strtol, strtoul e sscanf (__isoc23_*), che esistono solo da glibc
// 2.38: il programma non partirebbe sui sistemi precedenti. Qui sono definite
// nel programma stesso appoggiandosi alle funzioni classiche; le differenze
// del C23 (prefisso binario "0b") non riguardano GLFW.

package main

/*
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

long __isoc23_strtol(const char *nptr, char **endptr, int base) {
	return strtol(nptr, endptr, base);
}

unsigned long __isoc23_strtoul(const char *nptr, char **endptr, int base) {
	return strtoul(nptr, endptr, base);
}

int __isoc23_sscanf(const char *s, const char *format, ...) {
	va_list ap;
	va_start(ap, format);
	int n = vsscanf(s, format, ap);
	va_end(ap);
	return n;
}
*/
import "C"
