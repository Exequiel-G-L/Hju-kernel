ENTRY(_start)
PHDRS
{
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}
SECTIONS
{
  . = 0x200000;
  .text : ALIGN(4096) { *(.text .text.*) } :text
  .rodata : ALIGN(4096) { *(.rodata .rodata.*) } :text
  .data : ALIGN(4096)
  {
    *(.data .data.*)
    *(.dynamic)
    *(.got .got.*)
  } :data
  .bss : ALIGN(4096) { *(COMMON) *(.bss .bss.*) } :data
  __hju_text_start = ADDR(.text);
  __hju_text_end = ADDR(.text) + SIZEOF(.text);
  __hju_rodata_start = ADDR(.rodata);
  __hju_rodata_end = ADDR(.rodata) + SIZEOF(.rodata);
  __hju_data_start = ADDR(.data);
  __hju_data_end = ADDR(.bss) + SIZEOF(.bss);
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr) }
}
