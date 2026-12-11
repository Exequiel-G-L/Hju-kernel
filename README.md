# HJÚ OS — base inicial

Base del ecosistema Hjú: cargador UEFI propio y kernel bare-metal escrito en Rust para x86_64 de 64 bits. El arranque usa UEFI y no depende de GRUB ni Limine.

## Estructura

```text
bootloader-uefi/  Aplicación UEFI, lectura FAT, GOP y handoff
kernel/           Kernel Rust no_std/no_main, linker script y UART COM1
egl-format/       Formato EGL v1 de imagen arrancable y BootInfo compartidos
scripts/          Gestor EGL, empaquetado del kernel, compilación y ejecución QEMU
```

La cabecera `.egl` v1 ocupa 32 bytes little-endian: magic `EGL\0`, versión `u16`, flags `u16`, `entry_offset u64`, `code_size u64` y `bss_size u64`. El empaquetador acepta solo ELF64 x86_64 `ET_EXEC` de dirección fija, rechaza segmentos W+X y dependencias de carga dinámica, y separa el BSS final del payload. El bootloader limita el tamaño, comprueba la longitud real y limpia el BSS.

## Compilar

Requisitos: Rust stable con targets `x86_64-unknown-uefi` y `x86_64-unknown-none`, Python 3, QEMU y firmware OVMF para ejecutar.

```powershell
rustup target add x86_64-unknown-uefi x86_64-unknown-none
.\scripts\build.ps1
cargo test -p egl-kernel --lib
```

El script compila por separado el cargador UEFI y el kernel bare-metal en debug, y crea `target\egl\KERNEL.EGL`. Para generar también el kernel optimizado release:

```powershell
cargo build -p egl-kernel --release --target x86_64-unknown-none
python .\scripts\pack_egl.py .\target\x86_64-unknown-none\release\egl-kernel .\target\egl\KERNEL-RELEASE.EGL
```

Para arrancar el build debug en QEMU con OVMF:

```powershell
.\scripts\run-qemu.ps1 -OvmfCode 'C:\ruta\OVMF_CODE.fd' -OvmfVars 'C:\ruta\OVMF_VARS.fd'
```

QEMU presenta un volumen FAT con `EFI\BOOT\BOOTX64.EFI` y `EFI\EGL\KERNEL.EGL`. El banner `HJÚ OS kernel x86_64` sale por COM1. El framebuffer se describe en `BootInfo` cuando GOP ofrece uno lineal.

## Alcance y dirección

El foco de esta base es el kernel x86_64. Al entrar, desactiva interrupciones, configura COM1, habilita CR0.WP y NX cuando CPUID lo permite, y configura la máscara XCR0 x87/SSE/AVX según el soporte enumerado (rechaza APs incompatibles). Reserva áreas XSAVE/FXSAVE alineadas e inicializadas para el BSP y cada AP preparado. La entrada de procesos todavía debe guardar/restaurar esas áreas al cambiar de contexto antes de habilitar ring 3. Luego instala su propia GDT, TSS e IDT. Mantiene pilas IST de 16 KiB para NMI, doble fallo y fallo de página. El contrato `BootInfo` v3 entre cargador y kernel lleva versión y tamaño explícitos, además de pasar la dirección RSDP de ACPI desde las tablas de configuración UEFI cuando está disponible. El cargador intenta reservar una página `LOADER_DATA` por debajo de 1 MiB para el futuro trampoline de AP; si el firmware no puede ofrecerla, el kernel sigue en modo BSP. El kernel verifica el rango y tipo UEFI de esa reserva cuando existe. Tras inicializar el inventario ACPI, asigna a cada AP descubierto una GDT, TSS y cinco pilas independientes de 16 KiB. Las GDT del BSP y de cada AP incluyen selectores planos de datos/código CPL 3; todavía no se seleccionan desde un retorno a user mode. El trampoline real/protected/long mode y el handoff por buzón están compilados; la secuencia INIT/SIPI se mantiene desactivada hasta validar el arranque en QEMU/OVMF. El kernel verifica el RSDP y las tablas RSDT/XSDT/MADT contra el mapa UEFI, conserva los identificadores APIC xAPIC/x2APIC de hasta 256 procesadores sin duplicados, registra el BSP como online y los APs como descubiertos con transiciones atómicas de startup; registra hasta 32 I/O APIC con su dirección MMIO y GSI base, y cuenta IOSAPIC por separado. También conserva las anulaciones de origen de interrupción ACPI, detecta duplicados y ofrece un resolvedor probado para IRQ ISA, GSI, polaridad y disparo. Lee CPUID e `IA32_APIC_BASE` para validar e informar si el procesador está en modo Local APIC desactivado, xAPIC o x2APIC, y comprueba la base xAPIC con la MADT. Antes de preparar páginas MMIO, exige que UEFI describa cada dispositivo como `MemoryMappedIO`, descarta solapamientos con descriptores de otros tipos, selecciona una entrada PAT UC, evita aliases físicos y mapea los controladores como supervisor RW, NX y no cacheables. Tras activar el nuevo CR3, inicializa el Local APIC del BSP, valida su ID con los procesadores habilitados de MADT, baja TPR, enmascara las entradas LVT sin handler y activa SVR con un handler espurio dedicado. También valida la versión y número de entradas de cada I/O APIC mapeado y enmascara todas sus redirecciones, preservando sus otros bits hasta que existan handlers y una política de rutas. El resolvedor puro rechaza rangos GSI superpuestos, fuera de límites o desbordados. Faltan drivers de dispositivos y activar rutas selectivas; el arranque real de los APs sigue pendiente.

Antes de salir de UEFI, el cargador reserva páginas `LOADER_DATA` para dos bitmaps dimensionados según la memoria convencional detectada. El kernel valida la versión y los rangos del mapa final, inicializa todas las páginas como reservadas y libera solo los marcos `CONVENTIONAL`; luego vuelve a reservar cualquier marco descrito también por una categoría no convencional, para que un solapamiento no libere memoria ocupada. Conserva la página nula, el kernel y las asignaciones del cargador, y limita los marcos al ancho físico informado por CPUID. El asignador procesa rangos y busca marcos por palabras de 64 bits, detecta rangos duplicados y doble liberación, puede asignar bloques físicos contiguos con alineación potencia de dos y valida el bloque completo antes de liberarlo. El estado global se comparte con un `SpinMutex`; las operaciones globales de memoria y paginación usan `lock_irqsave`, que desactiva interrupciones locales en x86_64 durante la sección crítica y restaura el estado anterior al liberar el lock. El lock no se puede usar desde NMI ni desde excepciones síncronas que puedan interrumpir al titular.
El módulo de memoria también ofrece un recorrido sin asignaciones de rangos `CONVENTIONAL` para preparar el mapa físico directo. Conserva los atributos UEFI, rechaza solapamientos antes de invocar al consumidor y convierte políticas UC/WC/WT/WB a índices de la PAT activa sin asumir posiciones fijas. Los atributos de caché ausentes o contradictorios se rechazan; la validación de solapamientos tiene un límite explícito de descriptores para acotar el trabajo sobre mapas malformados.

El kernel dispone de un `GlobalAlloc` con heap inicial de 2 MiB, ubicado en memoria alineada y reservada dentro de la imagen. Si se agota y el mapa directo está activo, reserva un hueco PML4 de kernel y añade memoria bajo demanda: intenta bloques contiguos de 2 MiB y usa marcos de 4 KiB como alternativa. La lista libre ordenada coalesce bloques contiguos, valida alineaciones altas y admite regiones virtuales separadas sin confundirlas con los huecos entre ellas. El mapa directo ocupa las ranuras PML4 necesarias, cubre rangos `CONVENTIONAL` con permisos RW/NX y selecciona PAT según UEFI; `physical_to_virtual` solo entrega direcciones que traducen al marco solicitado. Tras activar ese mapa, el proveedor de tablas de páginas puede obtener hasta 512 marcos adicionales del asignador físico y accederlos por el alias directo. El crecimiento del heap queda limitado por memoria y espacio virtual disponibles; el pool temprano de 64 tablas todavía puede limitar la construcción inicial del mapa.

La biblioteca `egl_kernel::paging` implementa primitivas x86_64 de cuatro niveles con mapeo y desmapeo de 4 KiB, 2 MiB y 1 GiB (este último solo cuando CPUID anuncia PDPE1GB), selección explícita de las ocho entradas PAT, traducción de permisos efectivos, protección de páginas regulares y división de hojas enormes 1 GiB→2 MiB→4 KiB sin perder los vecinos. Expone búsqueda de entradas PAT UC y WB para no asumir el tipo de caché del índice cero. Reserva las entradas PML4 recursivas y restringe las páginas accesibles desde usuario a la mitad canónica baja. Durante el arranque, el kernel clona la jerarquía UEFI a un pool temprano de 64 tablas, conserva páginas enormes y remapea la entrada PML4 recursiva; una vez activo el mapa directo, puede ampliar las tablas con hasta 512 marcos físicos registrados. Protege `.text` como solo lectura y ejecutable, `.rodata` como solo lectura y no ejecutable, y `.data`/heap como lectura/escritura y no ejecutable cuando CPUID confirma NX. Antes del cambio de CR3 valida las extensiones de BootInfo, el mapa UEFI y el bitmap, las pilas y tablas GDT/IDT/TSS, y que cada página del pool temprano tenga mapeo identidad. Las operaciones de `boot_paging` serializan lectores y cambios de tablas antes de tomar el lock del mapper; al cambiar una página, envían el IPI reservado y esperan la invalidación de cada CPU online antes de devolver marcos. Las primitivas `egl_kernel::paging::Mapper` siguen editando tablas sin invalidación de hardware; la lectura de las tablas UEFI de origen presupone que sus marcos tienen mapeo identidad.

Las bibliotecas de heap, paginación, marcos, mapa UEFI y sincronización se prueban con memoria simulada (`cargo test -p egl-kernel --lib`). Las primeras 32 excepciones imprimen vector, RIP, código de error y RFLAGS por COM1; el fallo de página también imprime CR2. Los vectores 32..254 usan stubs con pila IST4, guardan/restauran el estado extendido habilitado con XSAVE (FXSAVE como respaldo), incrementan contadores y envían EOI por xAPIC/x2APIC. Las rutas externas siguen enmascaradas y IF permanece desactivado; el arranque real aún requiere validación en QEMU. El idle usa `hlt`. El módulo syscall_abi fija un primer contrato v1 x86-64 para registros, valores errno, rangos de usuario, flags de retorno y el frame IRETQ validado, con validadores puros. El dispatcher puro permite consultar la versión y devuelve ENOSYS para números no asignados; la entrada SYSCALL, la gestión de procesos y el cambio a CPL3 aún no están conectados ni probados. Faltan drivers de dispositivos, activar rutas selectivas, arranque de APs y gestión de procesos.

El `.egl` de arranque del kernel mantiene la cabecera binaria v1. Los paquetes de aplicaciones usan un contenedor ZIP con manifiesto JSON, lista de archivos y hashes SHA-256; ambos se distinguen por su contenido. El gestor local `scripts/egl.py` puede crear, inspeccionar, verificar e instalar paquetes x86_64. Todavía no hay repositorio remoto, resolución de dependencias, firma criptográfica ni actualización/desinstalación transaccional.

Ejemplo de paquete local:

```powershell
python .\scripts\egl.py pack .\mi-app .\mi-app.egl --name mi-app --version 1.0.0
python .\scripts\egl.py verify .\mi-app.egl
python .\scripts\egl.py info .\mi-app.egl
python .\scripts\egl.py install .\mi-app.egl --root .\hju-root
```

El kernel se enlaza a `0x200000` y el loader solicita esas páginas exactas. Esta estrategia no reubica ELF ni crea un mapa directo de memoria física; sí clona la jerarquía UEFI a tablas propias y activa esa raíz tras validar los mapeos críticos. Tras `ExitBootServices`, el framebuffer depende de que el firmware mantenga accesible su mapeo.

La capa de arquitectura codifica y emite IPI fixed/INIT/SIPI/NMI por xAPIC o x2APIC. xAPIC espera el estado de envío con un límite; x2APIC escribe su ICR MSR y no ofrece confirmación de que el destino haya atendido la interrupción. `smp::TlbShootdown` coordina por generación, usa buzones atómicos por CPU y falla de forma segura si no puede confirmar. El vector reservado ya está conectado al handler IPI y las operaciones de `boot_paging`; un fallo de sincronización detiene los CPUs mediante NMI. El flujo de varios núcleos aún no está probado en hardware y ningún AP está online porque falta su protocolo de arranque.
