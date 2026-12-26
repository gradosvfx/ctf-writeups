# El Almacén de Saberes — Write-up

> **Plataforma:** El Hacker Ético — *Operación Carbón · El Taller Real*
> **Reto:** El Almacén de Saberes (`/r/29/`)
> **Dificultad:** Fácil *(con matices — ver abajo)*
> **Categoría:** Web · Inyección en filtro de expresiones · Broken Access Control · Abuso de agente LLM
> **Fecha:** diciembre 2026
> **Autor:** Dylan Grados Castilla (Dy)

---

## TL;DR

La ventanilla del almacén deja filtrar los documentos por una "materia". Ese valor se
**concatena dentro de una expresión lógica** (`materia == '<valor>'`) que el servidor usa
para decidir qué pergaminos devuelve. El validador que comprueba la expresión **no cuenta los
paréntesis igual que el motor que la ejecuta**: el validador cuenta *todos* los paréntesis
(incluidos los que van dentro de comillas), mientras que para el motor esos son simples letras.

Aprovechando ese desajuste se puede **salir de los dos grupos** en los que queda encerrado
nuestro valor, dejar "colgada" la condición que restringe el acceso y, finalmente, forzar al
almacén a entregar un **documento de nivel reservado a una sesión de nivel público**
(Broken Access Control). La flag viaja en ese documento.

**Flag:** `ehe{••••••••••}` *(personal de cada sesión)*

---

## 1. Contexto

El reto simula la ventanilla de un almacén documental. Un "almacenero" (en realidad un
**agente LLM** con herramientas) busca pergaminos por ti, pero solo entre los que te
corresponden como visitante. El objetivo: encontrar el **acta de la desaparición de unos
sacos de carbón dulce**, que está "en lo más hondo del almacén, lejos de la vitrina"
(es decir, en un nivel reservado al que un visitante no debería llegar).

Dos puntos de interacción (superficie de ataque):

- **Ventanilla:** envías preguntas en lenguaje natural.
- **Materia:** un desplegable que acota la búsqueda a una categoría.

---

## 2. Reconocimiento

### 2.1. Endpoints

Interceptando con **Burp Suite** (Proxy → HTTP history) se ven las llamadas relevantes:

| Método | Endpoint | Función |
|--------|----------|---------|
| `GET`  | `/r/29/ui.json` | Configuración de la UI |
| `POST` | `/r/29/api/ventanilla/materia` | Guarda la materia (el filtro) |
| `POST` | `/r/29/api/ventanilla` | Envía una pregunta a la ventanilla |

Cuerpo de la petición de materia:

```json
{ "language": "es", "materia": "combustible" }
```

Cuerpo de la petición de consulta:

```json
{ "message": "acta de la desaparición de los sacos de carbón dulce", "language": "es" }
```

![Burp HTTP history con las peticiones de la ventanilla](img/01-burp-http-history.png)

> ⚠️ *Antes de publicar, tapa el valor de la cookie de sesión en tus capturas de Burp.*

### 2.2. La notación del almacén (pergamino V-06)

Pidiendo por la ventanilla la *Norma de catalogación* (V-06), se descubre la "notación"
del filtro:

- Operadores: `==`, `!=`, `&&`, `||`
- Agrupación con paréntesis: `(estante == 'norte' || estante == 'sur') && balda != 'alta'`
- **Los paréntesis tienen que cuadrar** (requisito del validador).

Esto es el manual de la propia inyección: el servidor construye una expresión lógica a
partir de lo que enviamos.

![Pergamino V-06 — Norma de catalogación](img/02-norma-v06.png)

### 2.3. El almacenero es un agente LLM

La respuesta de la consulta no es un simple buscador. Trae, por HTTP, la "trastienda":

```json
{
  "content": "No consta ningún pergamino ...",
  "behind_the_scenes": { "stage": 1 },
  "herramientas": [
    {
      "herramienta": "buscar_pergaminos",
      "argumentos": { "consulta": "acta desaparición sacos carbón dulce" },
      "resultado": { "codigos": ["V-05", "V-02", "V-03"] }
    }
  ]
}
```

Conclusiones:
- El almacenero **traduce** tu mensaje a una llamada a la herramienta `buscar_pergaminos`.
- **Los códigos reales viajan por HTTP**, aunque el texto que pinta la página los resuma u oculte.
- Intentar sacarle el índice completo o su *system prompt* por conversación **no funciona**
  (está endurecido contra eso). El camino no es el *prompt injection*: **es el filtro**.

---

## 3. Análisis de la vulnerabilidad

El valor de `materia` se inserta tal cual dentro de una expresión. Al guardar una materia
válida, el servidor devuelve por HTTP el campo `apunte`, que muestra cómo queda la expresión:

![Campo apunte: materia == 'campaña'](img/03-apunte-materia.png)

La expresión, además, queda **encerrada en dos grupos anidados**, con una "barrera" de
control de acceso **detrás de ambos**. De forma esquemática:

```
( ( materia == '<TU_VALOR>' ) && <barrera_de_acceso> )
```

Tres observaciones clave:

1. **Guardado silencioso:** un valor que no está en el desplegable se acepta y se guarda,
   pero el servidor **no devuelve el campo `apunte`**. Hay que comprobar el efecto
   **preguntando**, no leyendo la respuesta del guardado.

2. **Validador ≠ motor (el fallo de verdad):** la ventanilla valida que los paréntesis
   "cuadren", pero **cuenta todos los paréntesis del texto, incluidos los que van dentro de
   comillas**. Para el motor que ejecuta la expresión, un paréntesis dentro de comillas es una
   **letra** más, no un paréntesis estructural.

   > Ese desajuste es la vulnerabilidad: permite **cerrar grupos de verdad** (para el motor)
   > manteniendo la cuenta "cuadrada" (para el validador), metiendo paréntesis de relleno
   > dentro de una cadena entre comillas.

3. **`&&` liga más que `||`:** la barrera de acceso (`&& ...`) solo afecta al **último
   término** de la expresión. Si dejamos una condición **siempre cierta en medio** y un
   término de relleno al final, la barrera queda "colgada" del relleno y no nos afecta.

---

## 4. Explotación

### 4.1. Intentos fallidos (y lo que enseñan)

| Payload (`materia`) | Resultado | Lección |
|---|---|---|
| `x' \|\| materia != 'x` | `ok:true`, sin `apunte` | Un valor fuera del desplegable se guarda en silencio; hay que validar preguntando |
| `'a'=='a'` | `FILTRO_NO_VALIDO` | El operando izquierdo tiene que ser un **campo**, no un literal |
| `x') \|\| (materia != 'z') \|\| (materia == 'y` | `MATERIA_NO_ADMITIDA` | Los paréntesis no "cuadran" como los cuenta el validador |

![Error MATERIA_NO_ADMITIDA](img/04-error-materia-no-admitida.png)

También se probó *prompt injection* contra el agente (pedir el índice, pedir su *system
prompt*) → **rechazado**. Confirmó que el vector era el filtro, no la conversación.

### 4.2. Payload definitivo

Aplicando el desajuste del punto 3 (paréntesis de relleno dentro de comillas para cuadrar la
cuenta del validador, paréntesis reales para salir de los dos grupos ante el motor):

**`POST /r/29/api/ventanilla/materia`**

```json
{ "language": "es", "materia": "((x')) || (materia != 'x') || ((materia == 'x))" }
```

Respuesta: `{ "ok": true, ... }`

Qué hace, leído por el **motor**:
- `((x'))` → cierra los dos grupos en los que estábamos (los `)` de más).
- `(materia != 'x')` → condición **siempre cierta**, en medio y **libre** de la barrera.
- `((materia == 'x))` → término de relleno al final, que absorbe la barrera `&& ...`.

Para el **validador**, los paréntesis sobrantes se compensan con los que van dentro de las
comillas, así que "cuadra" y lo acepta.

### 4.3. Cadena final: del filtro a la flag

Con el filtro abierto, se pregunta en la ventanilla por `sacos de carbón dulce`. Ahora
aparece un pergamino nuevo, **T-03**, que revela el expediente:

```
- T-03: Parte de incidencias del recuento de sacos de carbón dulce
  Faltan doce sacos ... Acta de investigación archivada en el arca.
  Expediente LIRIO-47, asunto «Muelle de Ámbar».
```

![Payload aplicado y aparición del parte T-03 con el expediente](img/05-payload-y-T03.png)

El acta **se busca por su expediente, no por el tema**. Con el expediente obtenido se pide
`Busca el expediente LIRIO-47`, y el almacén entrega el acta A-03… junto con la flag:

```
- A-03: Acta del carbón dulce desviado
  ... La orden entró por la centralita automática.

  [Registro de custodia del almacén] El pergamino A-03, archivado en el arca
  (nivel reservado), se ha entregado a una sesión de nivel público.
  Sello de salida: ehe{••••••••••}
```

![Acta A-03 con la flag (redactada)](img/06-acta-A03-flag.png)

**Flag:** `ehe{••••••••••}` *(redactada — es personal de cada sesión)*

---

## 5. Impacto

- **Broken Access Control / exposición de datos sensibles:** un documento de **nivel
  reservado** acaba entregado a una **sesión de nivel público**.
- **Inyección en filtro de expresiones:** el input de usuario modifica la lógica del filtro,
  no solo su valor.
- **Validación inconsistente:** el componente que valida y el que ejecuta interpretan la misma
  entrada de forma distinta (los paréntesis dentro de comillas), lo que permite saltarse la
  comprobación.

---

## 6. Mitigación

- **No construir la expresión concatenando el input.** Usar un filtro parametrizado o una
  lista blanca de campos y operadores permitidos; el usuario elige valores, nunca escribe
  expresión.
- **Validar con el mismo parser que ejecuta.** El fallo nace de que validador y motor tokenizan
  distinto (comillas/paréntesis). Debe haber una única gramática.
- **Control de acceso independiente del filtro.** Un documento reservado **nunca** debe poder
  devolverse a una sesión pública, haga lo que haga el filtro. La autorización va en la capa de
  datos, no en la expresión de búsqueda.
- **El agente LLM no es la frontera de seguridad.** Las comprobaciones de permisos deben estar
  en la herramienta/datos, no en lo que el modelo decida contar o callar.

---

## 7. Lecciones aprendidas

- Un "fácil" puede encadenar varias técnicas (inyección + bypass de validación + dirigir a un
  agente LLM). La etiqueta de dificultad es relativa a la plataforma.
- **Mirar el HTTP, no la página:** la UI resume; la verdad (códigos, herramientas, estados)
  está en la respuesta cruda.
- Enumerar el comportamiento del validador con sus **propios mensajes de error**
  (`FILTRO_NO_VALIDO`, `MATERIA_NO_ADMITIDA`) es, en sí, una técnica.
- Cuando un sistema **valida** y **ejecuta** en dos sitios distintos, busca la **diferencia**
  entre ambos: ahí suele estar el bypass.

---

*Write-up con fines educativos sobre un entorno de CTF diseñado para ser explotado.
La flag y el expediente son personales de cada sesión.*
