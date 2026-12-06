# Revisión preliminar de licencias de terceros

Revisión de metadatos realizada el 2026-12-06 para el código fuente del repositorio. No es una opinión
legal ni reemplaza revisar los avisos de cada paquete antes de redistribuir imágenes, binarios o copias
de dependencias.

## Dependencias bloqueadas

- `frontend/package-lock.json` contiene 156 paquetes terceros con versión. Sus metadatos reportan:
  102 MIT, 24 Apache-2.0, 13 ISC, 12 MPL-2.0, 2 BSD-3-Clause, 1 0BSD, 1 BlueOak-1.0.0 y 1 paquete
  con licencia compuesta MIT/ISC/BSD-3-Clause. El registro raíz del proyecto no se cuenta como paquete
  tercero. Todos los paquetes terceros del lockfile declaran un identificador de licencia.
- `docker/api/requirements.txt` fija 33 dependencias directas, incluidas dependencias de pruebas. Los
  metadatos instalados identifican licencias permisivas MIT, BSD y Apache; `psycopg` declara LGPL-3.0.
  Paquetes como SciPy y MLflow incluyen textos/avisos de componentes con licencias mixtas y requieren
  conservar sus avisos si se redistribuyen.
- No se distribuye `node_modules`, una imagen Docker construida ni una copia de las dependencias
  Python dentro del repositorio. El Dockerfile las descarga desde sus índices durante la compilación.

## Alcance y acciones

La comprobación leyó las versiones fijadas y los metadatos de licencias disponibles. No auditó cada
archivo fuente de dependencias transitivas ni generó un SBOM jurídico completo. Antes de redistribuir
una imagen o artefacto binario, generar un inventario de avisos/licencias de la distribución final y
revisar obligaciones de MPL-2.0, LGPL y licencias de componentes incluidos en ruedas científicas.

El código de FraudGuard Ops no tiene una licencia abierta en este repositorio. La autorización
académica de publicación se registra en [`PUBLICATION_PERMISSION.md`](PUBLICATION_PERMISSION.md); no
debe interpretarse como una concesión MIT ni como permiso para reutilización general.
