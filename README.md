# PCleaner

Aplicación de escritorio minimalista para **MediaHub** orientada a liberar espacio en disco de forma segura y no invasiva.

## Características del prototipo
- **Análisis no invasivo**: Omite automáticamente carpetas críticas del sistema (`Windows`, `Program Files`, `ProgramData`, `$Recycle.Bin`, `System Volume Information`, etc.) y nunca sigue enlaces simbólicos.
- **Prioridad por tamaño**: Muestra los archivos más pesados ordenados de mayor a menor, con umbral mínimo configurable.
- **Seguridad del usuario primero**:
  - **Protegido**: Bloquea la eliminación de archivos de sistema, controladores y dependencias críticas (`.sys`, `.dll`, `.drv`, `pagefile.sys`, etc.).
  - **Precaución**: Advierte sobre archivos con posibles dependencias (`AppData`, `node_modules`, `.venv`, `.exe`, `.db`, máquinas virtuales, etc.) y exige confirmación explícita.
  - **Seguro**: Identifica temporales, cachés y archivos multimedia/descargas grandes.
  - **Papelera de Reciclaje**: Nunca realiza borrado permanente; todo archivo eliminado se envía a la Papelera de Reciclaje de Windows.
- **Interfaz limpia**: Búsqueda instantánea dentro de la app, filtro por nivel de seguridad y acceso directo para abrir la ubicación original del archivo en el Explorador de Windows.

## Ejecución
```bash
pip install -r requirements.txt
python main.py
```

## Pruebas
```bash
python -m unittest discover -s tests -v
```
