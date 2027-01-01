package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const (
	langCookie        = "gw_lang"
	langCookieMaxAge  = 31536000
	tecnoCampusDomain = "tecnocampus.cat"
)

type i18nText struct {
	CA string
	ES string
}

// i18nDict maps the English source text to Catalan and Spanish.
var i18nDict = map[string]i18nText{
	// Login / onboarding / shell
	"PerfectLingua — Sign in":      {"PerfectLingua — Inicia sessió", "PerfectLingua — Iniciar sesión"},
	"Private proofreading gateway": {"Corrector privat", "Corrector privado"},
	"Sign in":                      {"Inicia sessió", "Iniciar sesión"},
	"or":                           {"o", "o"},
	"Continue with Google":         {"Continua amb Google", "Continuar con Google"},
	"Gateway":                      {"Corrector", "Corrector"},
	"Editor":                       {"Editor", "Editor"},
	"Dashboard":                    {"Panell", "Panel"},
	"Debug":                        {"Proves", "Pruebas"},
	"Main navigation":              {"Navegació principal", "Navegación principal"},
	"Privacy":                      {"Privadesa", "Privacidad"},
	"Privacy policy":               {"Política de privadesa", "Política de privacidad"},
	"Language":                     {"Idioma", "Idioma"},
	"Sign out":                     {"Tanca la sessió", "Cerrar sesión"},
	"Shown once":                   {"Mostrat una sola vegada", "Mostrado una sola vez"},
	"Copy password":                {"Copia la contrasenya", "Copiar contraseña"},
	"Copy URL":                     {"Copia l'URL", "Copiar URL"},
	"Copy it now; it cannot be recovered later.": {"Copia-ho ara; no es pot recuperar després.", "Cópialo ahora; no se puede recuperar después."},
	"New password for":                           {"Contrasenya nova per a", "Contraseña nueva para"},
	"Finish Google sign-up":                      {"Acaba de crear el compte amb Google", "Termina de crear la cuenta con Google"},
	"Set a password to finish creating your account. Minimum 8 characters.": {"Tria una contrasenya per acabar de crear el compte. Mínim 8 caràcters.", "Elige una contraseña para terminar de crear la cuenta. Mínimo 8 caracteres."},
	"Set password — PerfectLingua":                                          {"Estableix la contrasenya — PerfectLingua", "Establecer la contraseña — PerfectLingua"},
	"Set password":                                                          {"Estableix la contrasenya", "Establecer contraseña"},
	"Password":                                                              {"Contrasenya", "Contraseña"},
	"Username":                                                              {"Nom d'usuari", "Nombre de usuario"},
	"Show":                                                                  {"Mostra", "Mostrar"},
	"Show password":                                                         {"Mostra la contrasenya", "Mostrar contraseña"},
	"Hide password":                                                         {"Amaga la contrasenya", "Ocultar contraseña"},
	"Confirm password":                                                      {"Confirma la contrasenya", "Confirmar contraseña"},
	"Repeat new password":                                                   {"Repeteix la contrasenya nova", "Repite la contraseña nueva"},
	"Leave blank to keep":                                                   {"Deixa-ho en blanc per mantenir-la", "Déjalo en blanco para mantenerla"},
	"New password":                                                          {"Contrasenya nova", "Contraseña nueva"},
	"Current password":                                                      {"Contrasenya actual", "Contraseña actual"},
	"Confirm new password":                                                  {"Confirma la contrasenya nova", "Confirmar contraseña nueva"},
	"Change password":                                                       {"Canvia la contrasenya", "Cambiar contraseña"},
	"Updates your password and signs out your other sessions. Minimum 8 characters.": {"Canvia la contrasenya i tanca les altres sessions. Mínim 8 caràcters.", "Cambia la contraseña y cierra las demás sesiones. Mínimo 8 caracteres."},
	"Danger zone — PerfectLingua": {"Seguretat — PerfectLingua", "Seguridad — PerfectLingua"},
	"Danger zone":                 {"Seguretat", "Seguridad"},

	// Dashboard
	"Dashboard — PerfectLingua": {"Panell — PerfectLingua", "Panel — PerfectLingua"},
	"New extension URL":         {"URL nova de l'extensió", "Nueva URL de la extensión"},
	"This URL is a bearer credential. Keep it out of screenshots, chat and logs.": {"Aquesta URL funciona com una contrasenya d'accés. No la compartis ni la pengis en captures, xats o registres.", "Esta URL funciona como una contraseña de acceso. No la compartas ni la pegues en capturas, chats o registros."},
	"Your device tokens": {"Tokens dels teus dispositius", "Tokens de tus dispositivos"},
	"Tokens are private to your account. One URL per browser or device; revoking takes effect immediately.": {"Els tokens només són teus. Fes servir una URL per navegador o dispositiu; si els revoques, es desactiven a l'instant.", "Los tokens son solo tuyos. Usa una URL por navegador o dispositivo; al revocarlos se desactivan al instante."},
	"Expiry (days)": {"Caducitat (dies)", "Caducidad (días)"},
	"Create token":  {"Crea un token", "Crear un token"},
	"Label":         {"Etiqueta", "Etiqueta"},
	"Status":        {"Estat", "Estado"},
	"Created":       {"Creat", "Creado"},
	"Expires":       {"Caduca", "Caduca"},
	"Last used":     {"Últim ús", "Último uso"},
	"Actions":       {"Accions", "Acciones"},
	"Revoke":        {"Revoca", "Revocar"},
	"Replace":       {"Substitueix", "Reemplazar"},
	"Revoke this token? This takes effect immediately.": {"Vols revocar aquest token? Es desactiva a l'instant.", "¿Revocar este token? Se desactiva al instante."},
	"Replacement expiry days":                           {"Dies de caducitat del substitut", "Días de caducidad del reemplazo"},
	"No device tokens yet. Create one above.":           {"Encara no tens cap token. Crea'n un aquí dalt.", "Todavía no tienes ningún token. Crea uno arriba."},
	"Extension setup":                                   {"Configuració de l'extensió", "Configuración de la extensión"},
	"Use the official LanguageTool extension unchanged and point its custom server URL at one of your device tokens.": {"Fes servir l'extensió oficial de LanguageTool sense canvis i apunta la seva URL de servidor personalitzada a un dels teus testimonis.", "Usa la extensión oficial de LanguageTool sin cambios y apunta su URL de servidor personalizada a uno de tus tokens."},
	"Open LanguageTool extension settings → Advanced / Custom server.":                                                {"Obre la configuració de l'extensió de LanguageTool → Avançat / Servidor personalitzat.", "Abre la configuración de la extensión de LanguageTool → Avanzado / Servidor personalizado."},
	"Paste the full URL ending in":                                                                    {"Enganxa l'URL completa acabada en", "Pega la URL completa terminada en"},
	"and allow remote checks if prompted.":                                                            {"i permet les comprovacions remotes si et demana.", "y permite las comprobaciones remotas si lo solicita."},
	"Add English (Australian) and Catalan (ca-ES) variants where available.":                          {"Afegeix les variants d'anglès (australià) i català (ca-ES) on estiguin disponibles.", "Añade las variantes de inglés (australiano) y catalán (ca-ES) donde estén disponibles."},
	"Use a separate token for each browser or device; replace or revoke lost tokens above.":           {"Fes servir un testimoni diferent per a cada navegador o dispositiu; substitueix o revoca els perduts a dalt.", "Usa un token distinto para cada navegador o dispositivo; reemplaza o revoca los perdidos arriba."},
	"The extension URL is a secret. Anyone with it can use the token until it expires or is revoked.": {"L'URL de l'extensió és com una contrasenya. Qui la tingui pot usar el token fins que caduqui o es revoqui.", "La URL de la extensión es como una contraseña. Cualquiera que la tenga puede usar el token hasta que caduque o se revoque."},
	"Your stats":                {"Les teves estadístiques", "Tus estadísticas"},
	"All time · 30-day chart":   {"Tot el temps · gràfic de 30 dies", "Todo el tiempo · gráfico de 30 días"},
	"Total words":               {"Total de paraules", "Total de palabras"},
	"Total mistakes":            {"Total d'errors", "Total de errores"},
	"Checks":                    {"Comprovacions", "Comprobaciones"},
	"Mistakes caught":           {"Errors detectats", "Errores detectados"},
	"Checks run":                {"Comprovacions fetes", "Comprobaciones hechas"},
	"Words checked per day":     {"Paraules comprovades per dia", "Palabras comprobadas por día"},
	"Mistakes found per day":    {"Errors trobats per dia", "Errores encontrados por día"},
	"Mistakes found":            {"Errors trobats", "Errores encontrados"},
	"Words checked":             {"Paraules comprovades", "Palabras comprobadas"},
	"Activity summary":          {"Resum d'activitat", "Resumen de actividad"},
	"Daily activity":            {"Activitat diària", "Actividad diaria"},
	"Most common mistakes":      {"Errors més freqüents", "Errores más frecuentes"},
	"No mistakes recorded yet.": {"Encara no hi ha errors registrats.", "Todavía no hay errores registrados."},
	"Detailed stats are off. Only total words, checks and errors are stored.": {"Les estadístiques detallades estan desactivades. Només es guarden els totals de paraules, comprovacions i errors.", "Las estadísticas detalladas están desactivadas. Solo se guardan los totales de palabras, comprobaciones y errores."},
	"No activity yet. Stats appear after you check some text.":                {"Encara no hi ha activitat. Les estadístiques apareixeran quan comprovis text.", "Todavía no hay actividad. Las estadísticas aparecerán cuando compruebes texto."},
	"No checks recorded yet. Stats appear after you check text.":              {"Encara no hi ha comprovacions. Les estadístiques apareixeran quan comprovis text.", "Todavía no hay comprobaciones. Las estadísticas aparecerán cuando compruebes texto."},
	"Daily words and mistakes chart":                                          {"Gràfic diari de paraules i errors", "Gráfico diario de palabras y errores"},
	"Desktop Chrome":                                                          {"Chrome d'escriptori", "Chrome de escritorio"},

	// Debug playground
	"Debug — PerfectLingua":         {"Proves — PerfectLingua", "Pruebas — PerfectLingua"},
	"Debug · Validation playground": {"Depuració · Zona de proves de validació", "Depuración · Zona de pruebas de validación"},
	"Text is sent to the local engine for this request and is not stored. Checks add aggregate counts to your stats.": {"El text s'envia al corrector local per a aquesta comprovació i no es guarda. Les comprovacions només actualitzen els comptadors de les estadístiques.", "El texto se envía al corrector local para esta comprobación y no se guarda. Las comprobaciones solo actualizan los contadores de las estadísticas."},
	"Spanish":                      {"Castellà", "Español"},
	"Catalan":                      {"Català", "Catalán"},
	"English (AU)":                 {"Anglès (AU)", "Inglés (AU)"},
	"Auto-detect":                  {"Detecta l'idioma", "Detectar idioma"},
	"es-ES — Spanish":              {"es-ES — Castellà", "es-ES — Español"},
	"ca-ES — Catalan":              {"ca-ES — Català", "ca-ES — Catalán"},
	"en-AU — English (Australian)": {"en-AU — Anglès (Austràlia)", "en-AU — Inglés (Australia)"},
	"Text to check":                {"Text a comprovar", "Texto a comprobar"},
	"Auto-check polling · Ctrl/⌘ + Enter for immediate check": {"Comprovació automàtica · Ctrl/⌘ + Enter per comprovar ara", "Comprobación automática · Ctrl/⌘ + Enter para comprobar ahora"},
	"Debug polling": {"Interval de comprovació", "Intervalo de comprobación"},
	"Automatic checks for this debug playground run on this interval.": {"Aquesta zona de proves comprova el text automàticament cada cert temps.", "Esta zona de pruebas comprueba el texto automáticamente cada cierto tiempo."},
	"Admin:":                                    {"Administrador:", "Administrador:"},
	"disables polling;":                         {"desactiva el sondeig;", "desactiva el sondeo;"},
	"means literal 0 ms delay.":                 {"vol dir un retard literal de 0 ms.", "significa un retardo literal de 0 ms."},
	"Minimum 200 ms.":                           {"Mínim 200 ms.", "Mínimo 200 ms."},
	"Polling interval (ms)":                     {"Interval (ms)", "Intervalo (ms)"},
	"Sample sentences":                          {"Frases d'exemple", "Frases de ejemplo"},
	"Type or paste text, or load a sample…":     {"Escriu o enganxa text, o carrega un exemple…", "Escribe o pega texto, o carga un ejemplo…"},
	"Suggestions:":                              {"Suggeriments:", "Sugerencias:"},
	"No matches — no issues found.":             {"Cap coincidència — tot correcte.", "Sin coincidencias — todo correcto."},
	"(no message)":                              {"(sense missatge)", "(sin mensaje)"},
	"Request failed: network or gateway error.": {"No s'ha pogut connectar amb el servei. Torna-ho a provar.", "No se ha podido conectar con el servicio. Inténtalo de nuevo."},
	"Request failed:":                           {"No s'ha pogut completar la sol·licitud:", "No se ha podido completar la solicitud:"},
	"Are you sure?":                             {"Segur que vols continuar?", "¿Seguro que quieres continuar?"},
	"Saved:":                                    {"Desat:", "Guardado:"},
	"Current:":                                  {"Actual:", "Actual:"},
	"disabled":                                  {"desactivat", "desactivado"},

	// Editor
	"Editor — PerfectLingua":       {"Editor — PerfectLingua", "Editor — PerfectLingua"},
	"0 words":                      {"0 paraules", "0 palabras"},
	"0 characters":                 {"0 caràcters", "0 caracteres"},
	"Preview":                      {"Previsualització", "Vista previa"},
	"grammar":                      {"gramàtica", "gramática"},
	"Issues":                       {"Problemes", "Problemas"},
	"Text editor":                  {"Editor de text", "Editor de texto"},
	"Markdown formatting":          {"Formatació Markdown", "Formato Markdown"},
	"Bold (Ctrl+B)":                {"Negreta (Ctrl+B)", "Negrita (Ctrl+B)"},
	"Italic (Ctrl+I)":              {"Cursiva (Ctrl+I)", "Cursiva (Ctrl+I)"},
	"Strikethrough (Ctrl+Shift+X)": {"Ratllat (Ctrl+Shift+X)", "Tachado (Ctrl+Shift+X)"},
	"Inline code (Ctrl+E)":         {"Codi en línia (Ctrl+E)", "Código en línea (Ctrl+E)"},
	"Link (Ctrl+L)":                {"Enllaç (Ctrl+L)", "Enlace (Ctrl+L)"},
	"Heading":                      {"Títol", "Título"},
	"Bulleted list":                {"Llista amb pics", "Lista con viñetas"},
	"Numbered list":                {"Llista numerada", "Lista numerada"},
	"Write or paste text. Markdown preview and checks update automatically…": {"Escriu o enganxa text. La previsualització Markdown i les comprovacions s'actualitzen automàticament…", "Escribe o pega texto. La vista previa Markdown y las comprobaciones se actualizan automáticamente…"},
	"Resize editor and preview": {"Redimensiona l'editor i la previsualització", "Redimensiona el editor y la vista previa"},
	"Suggestion":                {"Suggeriment", "Sugerencia"},
	"Close":                     {"Tanca", "Cerrar"},
	"No suggestions.":           {"Cap suggeriment.", "Sin sugerencias."},
	"Nothing to preview.":       {"Encara no hi ha res a mostrar.", "No hay nada que mostrar."},
	"Ctrl+D duplicate · Ctrl+Shift+K delete · Alt+↑/↓ move": {"Ctrl+D duplica · Ctrl+Shift+K esborra · Alt+↑/↓ mou", "Ctrl+D duplica · Ctrl+Shift+K borra · Alt+↑/↓ mueve"},
	"Detected:": {"Idioma detectat:", "Idioma detectado:"},
	"Welcome, %s. As a TecnoCampus student you have free access to PerfectLingua.": {"Hola, %s! Benvingut/da a PerfectLingua. Com a estudiant de TecnoCampus hi tens accés gratuït.", "¡Hola, %s! Te damos la bienvenida a PerfectLingua. Como estudiante de TecnoCampus tienes acceso gratuito."},
	"Completing Google sign-in…":             {"Iniciant sessió amb Google…", "Iniciando sesión con Google…"},
	"Return to sign in":                      {"Torna a l'inici de sessió", "Volver al inicio de sesión"},
	"Copied":                                 {"Copiat", "Copiado"},
	"No errors found!":                       {"Cap error!", "¡Sin errores!"},
	"The text is clean.":                     {"El text és correcte.", "El texto es correcto."},
	"Copy debug JSON":                        {"Copia el JSON de depuració", "Copiar JSON de depuración"},
	"Report issue":                           {"Informa d'un problema", "Informar de un problema"},
	"Only PerfectLingua:":                    {"Només PerfectLingua:", "Solo PerfectLingua:"},
	"Only LanguageTool:":                     {"Només LanguageTool:", "Solo LanguageTool:"},
	"Both:":                                  {"Tots dos:", "Ambos:"},
	"Compare with official LanguageTool 6.8": {"Compara amb el LanguageTool oficial 6.8", "Comparar con el LanguageTool oficial 6.8"},
	"Text is sent to the local engine for this request and is not stored. Debug checks do not count toward your stats.": {"El text s'envia al motor local per a aquesta sol·licitud i no es desa. Les comprovacions de depuració no compten per a les estadístiques.", "El texto se envía al motor local para esta solicitud y no se guarda. Las comprobaciones de depuración no cuentan para tus estadísticas."},
	"not configured":                      {"no configurat", "no configurado"},
	"comparison engine is not configured": {"el motor de comparació no està configurat", "el motor de comparación no está configurado"},
	"comparison engine unavailable":       {"no es pot contactar amb el motor de comparació", "no se puede contactar con el motor de comparación"},
	"comparison engine timed out":         {"el motor de comparació ha trigat massa", "el motor de comparación ha tardado demasiado"},
	"comparison engine returned an error": {"el motor de comparació ha retornat un error", "el motor de comparación ha devuelto un error"},
	"invalid comparison response":         {"resposta de comparació no vàlida", "respuesta de comparación no válida"},
	"Link":                                {"Enllaç", "Enlace"},
	"Quote":                               {"Cita", "Cita"},
	"List":                                {"Llista", "Lista"},
	"For “":                               {"Per a «", "Para «"},
	"”.":                                  {"».", "»."},
	"Also revoke all my device tokens":    {"Revoca també tots els testimonis dels meus dispositius", "Revocar también todos mis tokens de dispositivo"},
	"Google sign-in":                      {"Inici de sessió amb Google", "Inicio de sesión con Google"},
	"Signed in with":                      {"Sessió iniciada amb", "Sesión iniciada con"},
	"Unlink Google":                       {"Desvincula Google", "Desvincular Google"},
	"Unlink":                              {"Desvincula", "Desvincular"},
	"This is the Google account used to register this account; it cannot be unlinked.":     {"Aquest és el compte de Google amb què vas crear el compte; no es pot desvincular.", "Esta es la cuenta de Google con la que creaste la cuenta; no se puede desvincular."},
	"Password confirmed. Choose the Google account to link in the next few minutes.":       {"Contrasenya confirmada. Tria el compte de Google que vols vincular durant els pròxims minuts.", "Contraseña confirmada. Elige la cuenta de Google que quieres vincular durante los próximos minutos."},
	"Link a Google account to sign in without your password. Confirm your password first.": {"Vincula un compte de Google per entrar sense contrasenya. Primer confirma la contrasenya.", "Vincula una cuenta de Google para entrar sin contraseña. Primero confirma la contraseña."},
	"Promote": {"Fes administrador", "Hacer administrador"},
	"Demote":  {"Treu administrador", "Quitar administrador"},
	"Detailed stats disabled. Only total words, checks and errors remain.": {"Estadístiques detallades desactivades. Només queden els totals de paraules, comprovacions i errors.", "Estadísticas detalladas desactivadas. Solo quedan los totales de palabras, comprobaciones y errores."},
	"Words":                             {"Paraules", "Palabras"},
	"Mistakes":                          {"Errors", "Errores"},
	"Extension server URL":              {"URL del servidor de l'extensió", "URL del servidor de la extensión"},
	"username":                          {"nom d'usuari", "nombre de usuario"},
	"No detailed mistake data yet.":     {"Encara no hi ha dades detallades d'errors.", "Todavía no hay datos detallados de errores."},
	"No mistakes found in this period.": {"No s'han trobat errors en aquest període.", "No se han encontrado errores en este periodo."},
	"All time · last 30 days":           {"Tot el temps · últims 30 dies", "Todo el tiempo · últimos 30 días"},
	"word":                              {"paraula", "palabra"},
	"words":                             {"paraules", "palabras"},
	"mistakes":                          {"errors", "errores"},
	"character":                         {"caràcter", "carácter"},
	"characters":                        {"caràcters", "caracteres"},
	"Never":                             {"Mai", "Nunca"},
	"match":                             {"coincidència", "coincidencia"},
	"matches":                           {"coincidències", "coincidencias"},
	"language":                          {"idioma", "idioma"},
	"spelling":                          {"ortografia", "ortografía"},
	"style":                             {"estil", "estilo"},
	"punctuation":                       {"puntuació", "puntuación"},
	"words and mistakes":                {"paraules i errors", "palabras y errores"},

	// Admin
	"Admin — PerfectLingua": {"Administració — PerfectLingua", "Administración — PerfectLingua"},
	"Admin":                 {"Administració", "Administración"},
	"Copy this password now. It is not stored and cannot be shown again.":                       {"Copia aquesta contrasenya ara. No es desa i no es tornarà a mostrar.", "Copia esta contraseña ahora. No se guarda y no se volverá a mostrar."},
	"Share it only with the account owner. The old password and other sessions no longer work.": {"Comparteix-la només amb el propietari del compte. La contrasenya antiga i les altres sessions ja no funcionen.", "Compártela solo con el propietario de la cuenta. La contraseña antigua y las demás sesiones ya no funcionan."},
	"All-user stats": {"Estadístiques de tots els usuaris", "Estadísticas de todos los usuarios"},
	"Only the administrator can manage accounts. New users cannot manage other accounts.": {"Només l'administrador pot gestionar comptes. Els usuaris nous no poden gestionar altres comptes.", "Solo el administrador puede gestionar cuentas. Los usuarios nuevos no pueden gestionar otras cuentas."},
	"Add user":                    {"Afegeix usuari", "Añadir usuario"},
	"User":                        {"Usuari", "Usuario"},
	"Email / provider":            {"Correu / proveïdor", "Correo / proveedor"},
	"Role":                        {"Rol", "Rol"},
	"Last login":                  {"Últim inici de sessió", "Último inicio de sesión"},
	"Last access":                 {"Últim accés", "Último acceso"},
	"Last token use":              {"Últim ús del token", "Último uso del token"},
	"Tokens":                      {"Tokens", "Tokens"},
	"you":                         {"tu", "tú"},
	"Local":                       {"Local", "Local"},
	"Edit":                        {"Edita", "Editar"},
	"Confirm":                     {"Confirma", "Confirmar"},
	"Save":                        {"Desa", "Guardar"},
	"Generate password":           {"Genera una contrasenya", "Generar contraseña"},
	"Delete":                      {"Elimina", "Eliminar"},
	"Own password in Danger zone": {"Contrasenya pròpia a Seguretat", "Contraseña propia en Seguridad"},
	"All tokens":                  {"Tots els tokens", "Todos los tokens"},
	"Read-only view of every device token and its owner.": {"Vista de només lectura de tots els tokens de dispositiu i del seu propietari.", "Vista de solo lectura de todos los tokens de dispositivo y su propietario."},
	"Owner":              {"Propietari", "Propietario"},
	"No tokens yet.":     {"Encara no hi ha tokens.", "Todavía no hay tokens."},
	"Generated password": {"Contrasenya generada", "Contraseña generada"},
	"Statistics privacy": {"Estadístiques i privadesa", "Estadísticas y privacidad"},
	"Detailed stats store which rule IDs caught mistakes, per day. Basic mode keeps only total words, total errors, checks and daily word/error totals.": {"Les estadístiques detallades desen quines regles van detectar errors, per dia. El mode bàsic només guarda el total de paraules, errors, comprovacions i els totals diaris de paraules i errors.", "Las estadísticas detalladas guardan qué reglas detectaron errores, por día. El modo básico solo guarda el total de palabras, errores, comprobaciones y los totales diarios de palabras y errores."},
	"Store detailed statistics (mistake rule breakdown)": {"Desa estadístiques detallades (desglossament d'errors per regla)", "Guardar estadísticas detalladas (desglose de errores por regla)"},
	"Save stats setting": {"Desa la configuració d'estadístiques", "Guardar configuración de estadísticas"},
	"Turning detailed stats off deletes stored mistake rule breakdowns. Total words and total errors remain.": {"Desactivar les estadístiques detallades esborra els desglossaments d'errors desats. El total de paraules i el total d'errors es mantenen.", "Desactivar las estadísticas detalladas borra los desgloses de errores guardados. El total de palabras y el total de errores se mantienen."},
	"Users": {"Usuaris", "Usuarios"},

	// Auth, validation and common flash messages
	"Invalid login request.":                                    {"Sol·licitud d'inici de sessió no vàlida.", "Solicitud de inicio de sesión no válida."},
	"Login form expired. Please try again.":                     {"El formulari d'inici de sessió ha caducat. Torna-ho a provar.", "El formulario de inicio de sesión ha caducado. Inténtalo de nuevo."},
	"Invalid username or password.":                             {"Nom d'usuari o contrasenya incorrectes.", "Nombre de usuario o contraseña incorrectos."},
	"Too many login attempts. Try again later.":                 {"Has fet massa intents. Torna-ho a provar d'aquí a una estona.", "Demasiados intentos. Inténtalo de nuevo dentro de un rato."},
	"Too many sign-in attempts. Try again later.":               {"Has fet massa intents. Torna-ho a provar d'aquí a una estona.", "Demasiados intentos. Inténtalo de nuevo dentro de un rato."},
	"Google sign-in was cancelled.":                             {"Has cancel·lat l'inici de sessió amb Google.", "Has cancelado el inicio de sesión con Google."},
	"Google sign-in failed. Please try again.":                  {"No s'ha pogut iniciar sessió amb Google. Torna-ho a provar.", "No se ha podido iniciar sesión con Google. Inténtalo de nuevo."},
	"Google sign-in expired. Please try again.":                 {"La sessió amb Google ha caducat. Torna-ho a provar.", "La sesión con Google ha caducado. Inténtalo de nuevo."},
	"This Google account is not allowed to register.":           {"Aquest compte de Google no pot registrar-se.", "Esta cuenta de Google no puede registrarse."},
	"Could not sign in. Please try again.":                      {"No s'ha pogut iniciar la sessió. Torna-ho a provar.", "No se ha podido iniciar sesión. Inténtalo de nuevo."},
	"Session creation failed.":                                  {"No s'ha pogut crear la sessió.", "No se ha podido crear la sesión."},
	"Passwords do not match.":                                   {"Les contrasenyes no coincideixen.", "Las contraseñas no coinciden."},
	"New passwords do not match.":                               {"Les contrasenyes noves no coincideixen.", "Las contraseñas nuevas no coinciden."},
	"Current password is incorrect.":                            {"La contrasenya actual és incorrecta.", "La contraseña actual es incorrecta."},
	"Password changed.":                                         {"Contrasenya canviada.", "Contraseña cambiada."},
	"Password set. You can now sign in with your password too.": {"Contrasenya establerta. Ara també pots iniciar sessió amb la contrasenya.", "Contraseña establecida. Ahora también puedes iniciar sesión con la contraseña."},
	"Detailed stats enabled.":                                   {"Estadístiques detallades activades.", "Estadísticas detalladas activadas."},
	"Detailed stats disabled. Only totals are stored.":          {"Estadístiques detallades desactivades. Només es desen els totals.", "Estadísticas detalladas desactivadas. Solo se guardan los totales."},
	"Daily totals (UTC)":                                        {"Totals diaris (UTC)", "Totales diarios (UTC)"},
	"token":                                                     {"token", "token"},
	"tokens":                                                    {"tokens", "tokens"},
	"For":                                                       {"Per a", "Para"},
}

func normalizeLang(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ca", "ca-es", "ca_es":
		return "ca"
	case "es", "es-es", "es_es":
		return "es"
	case "en", "en-au", "en_au", "en-gb", "en-us":
		return "en"
	}
	return ""
}

func requestLang(r *http.Request) string {
	if c, err := r.Cookie(langCookie); err == nil {
		if lang := normalizeLang(c.Value); lang != "" {
			return lang
		}
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if lang := normalizeLang(tag); lang != "" {
			return lang
		}
	}
	return "en"
}

func tr(lang, key string) string {
	if lang == "ca" {
		if t, ok := i18nDict[key]; ok && t.CA != "" {
			return t.CA
		}
	}
	if lang == "es" {
		if t, ok := i18nDict[key]; ok && t.ES != "" {
			return t.ES
		}
	}
	return key
}

func isTecnoCampusEmail(email string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return false
	}
	domain := email[at+1:]
	return domain == tecnoCampusDomain || strings.HasSuffix(domain, "."+tecnoCampusDomain)
}

func (s *Server) setLangCookie(w http.ResponseWriter, lang string) {
	http.SetCookie(w, &http.Cookie{
		Name:     langCookie,
		Value:    lang,
		Path:     "/",
		MaxAge:   langCookieMaxAge,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ensureTecnoLanguage switches new TecnoCampus visitors to Catalan unless they
// already picked a language themselves.
func (s *Server) ensureTecnoLanguage(w http.ResponseWriter, r *http.Request, email string) {
	if !isTecnoCampusEmail(email) {
		return
	}
	if c, err := r.Cookie(langCookie); err == nil && normalizeLang(c.Value) != "" {
		return
	}
	s.setLangCookie(w, "ca")
}

func (s *Server) handleLanguage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	lang := normalizeLang(strings.TrimPrefix(r.URL.Path, "/lang/"))
	if lang == "" {
		http.NotFound(w, r)
		return
	}
	s.setLangCookie(w, lang)
	next := r.URL.Query().Get("next")
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n") {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleI18NJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	lang := requestLang(r)
	dict := make(map[string]string)
	if lang != "en" {
		for k, v := range i18nDict {
			if lang == "ca" && v.CA != "" {
				dict[k] = v.CA
			} else if lang == "es" && v.ES != "" {
				dict[k] = v.ES
			}
		}
	}
	raw, _ := json.Marshal(dict)
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fmt.Fprintf(w, "window.PL_LANG=%q;window.PL_I18N=%s;window.t=function(s){return Object.prototype.hasOwnProperty.call(window.PL_I18N,s)?window.PL_I18N[s]:s;};if(window.PL_LANG!=='en'&&document.documentElement){document.documentElement.classList.add('i18n-loading');}", lang, raw)
}
