# Autorización de publicación académica

**Proyecto:** FraudGuard Ops, Product Development, Universidad Galileo, 2026.
**Repositorio:** `vivianroca/fraudguard-ops`.
**Alcance:** publicación académica del repositorio y su historial preservado.

La instrucción GIT-05 del propietario del repositorio registra que el equipo de cuatro integrantes
está de acuerdo con publicar el código como parte del proyecto académico. Este registro documenta ese
permiso limitado para publicar el contenido del repositorio; no concede una licencia abierta de
software ni derechos generales de reutilización, modificación o redistribución.

No se añade licencia MIT ni otra licencia al código del proyecto. Los derechos y atribuciones de los
commits originales se conservan sin reescribir el historial. La autoría colectiva del equipo no cambia
los autores que figuran en Git. El cuarto integrante no tiene una identidad de autor Git atribuida en
las referencias revisadas; sus aportes se reconocen como contribución al proyecto del equipo y no se
adjudican a otra persona. La lista individual de contribuciones académicas debe basarse en los registros
del equipo, no en una inferencia automática de commits.

La autorización no modifica el repositorio upstream de Carmen. Los componentes de terceros mantienen
sus propias licencias y avisos; la revisión resumida está en
[`THIRD_PARTY_LICENSE_REVIEW.md`](THIRD_PARTY_LICENSE_REVIEW.md).

Gitleaks v8.30.1 detectó históricamente una cadena de versión sintética en el fixture aislado de
PostgreSQL por el identificador `key_version`. Se verificó que es metadato de procedencia, no material
criptográfico ni credencial; el código actual lo marca como falso positivo y el fingerprint histórico
exacto está en `.gitleaksignore`. El escaneo del historial y del árbol indexado no encontró otros
hallazgos.

La visibilidad del repositorio no se cambia mediante este documento. La propietaria decide y ejecuta
manualmente cualquier cambio de visibilidad después de revisar el diagnóstico GIT-05.
