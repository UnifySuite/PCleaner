# PCleaner v1.0.0

Aplicación de escritorio para **UnifySuite** orientada a analizar el uso de espacio en disco (estilo WizTree) y limpiar archivos temporales, cachés y basura en todo el PC de forma segura y no invasiva.

## Características principales

### 1. Limpieza Rápida en 1-Clic (Todo el PC)
- **Panel Hero**: Análisis automático en 1 clic que detecta gigabytes de archivos temporales y basura que pueden liberarse inmediatamente.
- **Categorías amigables**:
  - **Gráficos, Drivers y Juegos**: Shaders de NVIDIA DirectX (DXCache/GLCache), Direct3D (D3DSCache), Steam, Epic Games, AMD e instaladores residuales de controladores (`C:\AMD`, `C:\NVIDIA`).
  - **Navegadores y Aplicaciones**: Caché web y GPU de Chrome, Edge, Brave, Firefox, Opera, Discord, Spotify, Teams, Slack, OBS Studio (conservando siempre contraseñas, sesiones e historial).
  - **Temporales de Windows y Sistema**: Temporales del sistema (`Windows\Temp`, `AppData\Local\Temp`), descargas previas de Windows Update (`SoftwareDistribution\Download`), registros (`.log`) y volcados de error (`.dmp`).
  - **Descargas e Instaladores**: Detección de descargas interrumpidas (`.crdownload`, `.part`) e instaladores pesados acumulados en Descargas.
  - **Datos de Apps (AppData) y Proyectos**: Diagnóstico de carpetas pesadas en `AppData` (Local, LocalLow, Roaming) y dependencias de desarrollo (`node_modules`, `.venv`, `.cache`, `.gradle`, `.cargo`, `__pycache__`).
- **Seguridad primero**:
  - Todo elemento eliminado se envía a la **Papelera de Reciclaje de Windows** (nunca borrado permanente destructivo).
  - Archivos en uso por procesos activos se omiten automáticamente sin interrumpir la limpieza.
  - Archivos críticos del sistema operativo (`.sys`, `.dll`, `WindowsApps`, credenciales) están estrictamente protegidos.
- **Gestión de Papelera**: Consulta directa del espacio retenido en la Papelera de Windows y botón para vaciarla bajo confirmación cuando se desee recuperar el espacio definitivo en disco.

### 2. Explorador de Espacio (Estilo WizTree)
- **Árbol jerárquico interactivo**: Tamaño acumulado por carpeta, porcentaje respecto al padre con barra visual de uso, conteo de archivos/subcarpetas y categorización de seguridad.
- **Mapa visual de espacio (Treemap)**: Bloques proporcionales al tamaño renderizados con `QPainter`, con tooltips detallados, selección sincronizada con el árbol y navegación en profundidad (*drill-down*).
- **Navegación ágil**: Accesos directos a discos montados, perfil del usuario, `AppData\Local`, `C:\Users` o selector de carpetas personalizadas.

### 3. Archivos Más Pesados
- Listado de los archivos individuales más grandes con filtrado en tiempo real por nombre, tamaño mínimo configurable y nivel de seguridad, con acceso directo a su ubicación en el Explorador de Windows.

### 4. Interfaz Moderna y Coherente
- Barra lateral moderna con navegación intuitiva entre las vistas.
- Barra superior de Salud del Disco con indicador dinámico de estado (Saludable, Espacio Moderado, Espacio Crítico).
- Estilo visual limpio y sin distracciones.

---

## Ejecución local

```bash
pip install -r requirements.txt
python main.py
```

### Ejecutar pruebas
```bash
python -m unittest discover -s tests -v
```
