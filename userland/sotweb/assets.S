/* SPDX-License-Identifier: MIT
 * Los archivos de la página y el mapa de capacidades, dentro del ELF de sot_web: el panel no baja
 * nada de ningún otro lado. Las rutas las pone el Makefile. */
    .section .rodata

    .global web_index_html
    .global web_index_html_end
    .balign 8
web_index_html:
    .incbin WEB_INDEX_PATH
web_index_html_end:

    .global web_app_css
    .global web_app_css_end
    .balign 8
web_app_css:
    .incbin WEB_CSS_PATH
web_app_css_end:

    .global web_app_js
    .global web_app_js_end
    .balign 8
web_app_js:
    .incbin WEB_JS_PATH
web_app_js_end:

    .global web_caps_json
    .global web_caps_json_end
    .balign 8
web_caps_json:
    .incbin WEB_CAPS_PATH
web_caps_json_end:
