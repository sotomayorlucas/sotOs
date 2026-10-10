/*
 * daVE · LAS ZONAS HORARIAS QUE LA CAJA SABE CONTESTAR
 *
 * Una zona de Windows se nombra por su CLAVE (`HKLM\...\Time Zones\<clave>`) y de ahi sale todo lo demas: el sesgo, los nombres y las
 * reglas de horario de verano.  La persona dice la clave (persona/win-desk-01.toml, `timezone`) y daVE la busca aca; las TRES puertas
 * que dicen la zona —KUSER_SHARED_DATA.TimeZoneBias, NtQuerySystemInformation 44/102 y el registro— leen de esta tabla, asi que no
 * pueden contradecirse.  Una muestra que cruza el idioma (es-MX) con la zona (UTC) ve una sandbox: las sandboxes corren en UTC.
 *
 * Los nombres son los de una instalacion es-MX.  Los indices de tzres.dll (`@tzres.dll,-N`) Std -932 y Dlt -931 de UTC son los MEDIDOS; los de las demas
 * zonas NO estan medidos todavia (son el patron de Windows: Display, Dlt, Std consecutivos) — dicho para que nadie los cite como medidos.
 */
#ifndef DAVE_NT_TZ_H
#define DAVE_NT_TZ_H
#include <stdint.h>
#include <string.h>

typedef struct {
    uint16_t month, dow, week, hour;    /* SYSTEMTIME con wYear = 0: «la semana `week` (5 = la ultima) del dia `dow` del mes» */
} dave_tz_rule_t;

typedef struct {
    const char *key;                    /* el nombre de la clave · TimeZoneKeyName */
    int32_t bias;                       /* minutos AL OESTE de UTC (local = UTC - bias) */
    int32_t dlt_bias;                   /* 0 si la zona no tiene horario de verano */
    dave_tz_rule_t std, dlt;            /* month = 0: sin cambio de horario */
    int mui_display, mui_dlt, mui_std;  /* indices de tzres.dll */
    const char *display, *std_name, *dlt_name;
} dave_tz_t;

static const dave_tz_t DAVE_TZ[] = {
    { "UTC", 0, 0, {0,0,0,0}, {0,0,0,0}, -930, -931, -932,
      "(UTC) Hora universal coordinada", "Hora universal coordinada", "Hora universal coordinada" },
    /* Mexico abolio el horario de verano en 2022 (salvo la frontera): Windows 11 actualizado no tiene reglas para esta zona */
    { "Central Standard Time (Mexico)", 360, 0, {0,0,0,0}, {0,0,0,0}, -160, -161, -162,
      "(UTC-06:00) Guadalajara, Ciudad de México, Monterrey", "Hora estándar central (México)", "Hora de verano central (México)" },
    { "Pacific Standard Time", 480, -60, {11,0,1,2}, {3,0,2,2}, -210, -211, -212,
      "(UTC-08:00) Hora del Pacífico (EE.UU. y Canadá)", "Hora estándar del Pacífico", "Hora de verano del Pacífico" },
    { "Central Standard Time", 360, -60, {11,0,1,2}, {3,0,2,2}, -20, -21, -22,
      "(UTC-06:00) Hora central (EE.UU. y Canadá)", "Hora estándar central", "Hora de verano central" },
    { "Eastern Standard Time", 300, -60, {11,0,1,2}, {3,0,2,2}, -110, -111, -112,
      "(UTC-05:00) Hora del este (EE.UU. y Canadá)", "Hora estándar del este", "Hora de verano del este" },
    { "Argentina Standard Time", 180, 0, {0,0,0,0}, {0,0,0,0}, -1210, -1211, -1212,
      "(UTC-03:00) Ciudad de Buenos Aires", "Hora estándar de Argentina", "Hora de verano de Argentina" },
    { "SA Pacific Standard Time", 300, 0, {0,0,0,0}, {0,0,0,0}, -1200, -1201, -1202,
      "(UTC-05:00) Bogotá, Lima, Quito, Rio Branco", "Hora estándar de Sudamérica Pacífico", "Hora de verano de Sudamérica Pacífico" },
    { "Romance Standard Time", -60, -60, {10,0,5,3}, {3,0,5,2}, -1240, -1241, -1242,
      "(UTC+01:00) Bruselas, Copenhague, Madrid, París", "Hora estándar romance", "Hora de verano romance" },
};
#define DAVE_TZ_N ((unsigned)(sizeof(DAVE_TZ) / sizeof(DAVE_TZ[0])))

/* la zona por su clave · NULL o vacio o desconocida = UTC (la verdad de la caja) */
static inline const dave_tz_t *dave_tz_find(const char *key)
{
    if (key && key[0])
        for (unsigned i = 0; i < DAVE_TZ_N; ++i)
            if (strcmp(DAVE_TZ[i].key, key) == 0) return &DAVE_TZ[i];
    return &DAVE_TZ[0];
}

/* la zona por el indice que lleva el contexto de la caja (io.h, tz_index) · fuera de rango = UTC */
static inline const dave_tz_t *dave_tz_at(uint32_t i) { return i < DAVE_TZ_N ? &DAVE_TZ[i] : &DAVE_TZ[0]; }
static inline uint32_t dave_tz_index(const char *key) { return (uint32_t)(dave_tz_find(key) - DAVE_TZ); }

/* RTL_TIME_ZONE_INFORMATION (172 B) / RTL_DYNAMIC_TIME_ZONE_INFORMATION (432 B) en `out` (432 B, en ceros) */
static inline void dave_tz_put_ascii16(uint8_t *dst, const char *s, unsigned max_wc)
{
    for (unsigned i = 0; s[i] && i + 1 < max_wc; ++i) dst[2 * i] = (uint8_t)s[i];
}
static inline void dave_tz_put_rule(uint8_t *p, const dave_tz_rule_t *r)
{   /* SYSTEMTIME: wYear wMonth wDayOfWeek wDay wHour wMinute wSecond wMilliseconds */
    uint16_t st[8] = { 0, r->month, r->dow, r->week, r->hour, 0, 0, 0 };
    memcpy(p, st, sizeof(st));
}
static inline void dave_tz_rtl(const dave_tz_t *z, uint8_t out[432])
{
    char b[24];
    memset(out, 0, 432);
    memcpy(out + 0, &z->bias, 4);
    /* los nombres que guarda NT son las cadenas INDIRECTAS, no el texto */
    { int n = z->mui_std, k = 0; char d[12]; unsigned m = (unsigned)(-n);
      do { d[k++] = (char)('0' + m % 10); m /= 10; } while (m);
      memcpy(b, "@tzres.dll,-", 12); for (int i = 0; i < k; ++i) b[12 + i] = d[k - 1 - i]; b[12 + k] = 0;
      dave_tz_put_ascii16(out + 4, b, 32); }
    dave_tz_put_rule(out + 68, &z->std);
    { int32_t zero = 0; memcpy(out + 84, &zero, 4); }
    { int n = z->mui_dlt, k = 0; char d[12]; unsigned m = (unsigned)(-n);
      do { d[k++] = (char)('0' + m % 10); m /= 10; } while (m);
      memcpy(b, "@tzres.dll,-", 12); for (int i = 0; i < k; ++i) b[12 + i] = d[k - 1 - i]; b[12 + k] = 0;
      dave_tz_put_ascii16(out + 88, b, 32); }
    dave_tz_put_rule(out + 152, &z->dlt);
    memcpy(out + 168, &z->dlt_bias, 4);
    dave_tz_put_ascii16(out + 172, z->key, 128);
}

#endif
