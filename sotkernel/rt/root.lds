/* The root task's thread-local storage: its .tdata and .tbss, with the symbols src/root/start.c reads (it has no program headers to find them in). */
SECTIONS
{
    .tdata :
    {
        _tdata_start = . ;
        *(.tdata .tdata.* .gnu.linkonce.td.*)
        _tdata_end = . ;
    }
    .tbss (NOLOAD):
    {
        _tbss_start = . ;
        *(.tbss .tbss.* .gnu.linkonce.tb.*) *(.tcommon)
        _tbss_end = . ;
    }
}
INSERT AFTER .rodata;
