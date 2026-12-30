/* config.h del build freestanding de libmodbus para MercuriOS. Reemplaza al que genera ./configure:
 * ese describe el host. No se define HAVE_STRLCPY (se compila el strlcpy propio de libmodbus),
 * ni HAVE_ACCEPT4, ni HAVE_BYTESWAP_H. */
#ifndef MERCURIOS_LIBMODBUS_CONFIG_H
#define MERCURIOS_LIBMODBUS_CONFIG_H
#define PACKAGE_VERSION "3.1.10"
#define VERSION "3.1.10"
#endif
