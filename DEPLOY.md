# Desplegar Discord + D1 + R2

Este procedimiento publica el código con Wrangler y mantiene la web en el hosting actual. No requiere Supabase. Los recursos, secretos y cuentas reales no se crean desde los tests.

## 1. Preparar Discord

En [Discord Developer Portal](https://discord.com/developers/applications), creá una aplicación o usá la de CubicLauncher.

Anotá:

- **Application ID** → `DISCORD_CLIENT_ID`.
- **Client Secret** de OAuth2 → secreto `DISCORD_CLIENT_SECRET`.

En OAuth2 → Redirects agregá exactamente estos dos callbacks (el segundo corresponde al panel privado):

```text
https://auth.cubiclauncher.org/discord/callback
https://administrator.cubiclauncher.org/api/admin/auth/callback
```

Para desarrollo local, registrá además `http://localhost:8787/discord/callback` y `http://localhost:8787/api/admin/auth/callback`.

No hace falta bot ni permisos especiales: el login solo pide el scope `identify`.

## 2. Crear D1 y R2

Desde `CubAuth`, con Node 24.12+ y npm:

```sh
npm ci
npx wrangler login
npx wrangler d1 create cubauth
npx wrangler r2 bucket create cubicskins
```

Si ya creaste esos recursos, reutilizalos y obtené su identificación desde Cloudflare. R2 debe estar habilitado en la cuenta.

En `wrangler.jsonc`, reemplazá:

- `d1_databases[0].database_id`: el UUID real que devolvió `d1 create`.
- `DISCORD_CLIENT_ID`: el Application ID de Discord.
- `r2_buckets[0].bucket_name`: el nombre real del bucket (por ejemplo `cubicskins`).

Los bindings se llaman **DB** y **SKINS**; no cambies esos nombres. Verificá los dominios:

```json
{
  "PUBLIC_URL": "https://auth.cubiclauncher.org",
  "ACCOUNT_URL": "https://accounts.cubiclauncher.org",
  "WEB_ORIGINS": "https://accounts.cubiclauncher.org"
}
```

La ruta personalizada `auth.cubiclauncher.org` ya está declarada. La zona debe pertenecer a la cuenta de Cloudflare que uses. El bucket R2 puede permanecer privado: el Worker publica únicamente las texturas por su hash.

Aplicá la migración nueva a **D1**, sin ejecutar los archivos de `supabase/migrations`:

```sh
npx wrangler d1 migrations apply cubauth --remote
```

La migración incluye `0004_admin_and_bans.sql`, que comparten CubAuth y el panel privado `CubAdmin`: agrega los campos de suspensión (`ban_reason`, `banned_at`, `banned_by`), IDs opacos para sesiones y tokens, y las tablas `admin_users`, `admin_sessions`, `admin_login_failures`, `admin_audit_log`, `admin_action_guards` y `admin_rate_limits`. Además siembra las dos cuentas owner iniciales (`1224181541127717034` y `962589013921918996`). Aplicala **antes** de desplegar CubAuth o CubAdmin; es aditiva y deja funcionando los Workers anteriores durante la transición. No copies migraciones dentro de `CubAdmin`: la fuente de verdad es `CubAuth/migrations`.

## 3. Guardar secretos y la firma de Minecraft

```sh
npx wrangler secret put DISCORD_CLIENT_SECRET
```

Pegá el valor cuando Wrangler lo pida. No lo guardes en Git ni en la web. También podés cargarlo desde el dashboard de Cloudflare en **Workers & Pages → authserver → Settings → Variables and Secrets → Add → Secret** con el nombre `DISCORD_CLIENT_SECRET`; `wrangler deploy` conserva los secretos del Worker. La misma vía aplica para `SIGNING_PRIVATE_KEY` (`wrangler secret put SIGNING_PRIVATE_KEY` o el dashboard).

Si conservás la clave privada RSA del Worker actual y coincide con `SIGNING_PUBLIC_KEY` en `wrangler.jsonc`, mantené ese par. Si necesitás un par nuevo:

```sh
npm run keys
npx wrangler secret put SIGNING_PRIVATE_KEY < keys/private.pem
```

Copiá entonces el contenido de `keys/public.pem` a `SIGNING_PUBLIC_KEY` en `wrangler.jsonc` (como string JSON con saltos `\n`). El script de claves muestra material privado en tu terminal: no lo compartas ni lo publiques. Los archivos `keys/` están ignorados por Git.

Si la clave privada existente no está ya guardada en ese Worker, cargala con `wrangler secret put SIGNING_PRIVATE_KEY`. La clave pública y la privada deben pertenecer al mismo par.

## 4. Comprobar y publicar el Worker

```sh
npm run check
npm run deploy
```

`check` incluye TypeScript, pruebas del núcleo con SQLite, pruebas HTTP con D1/R2 locales y empaquetado de Wrangler sin publicar. Los tests usan Discord simulado; no crean usuarios ni envían mensajes a tu servidor.

Abrí `https://auth.cubiclauncher.org/`. Debe devolver JSON con los enlaces del frontend y `skinDomains` apuntando a `auth.cubiclauncher.org`.

Este despliegue cambia el backend activo: las credenciales y sesiones del sistema anterior dejan de funcionar. Las cuentas de Discord nuevas obtienen UUID nuevos. Mantené un respaldo de Supabase; no borres el proyecto anterior como parte de estos pasos.

## 5. Publicar la web

Desde `accounts.cubiclauncher.org`:

```sh
bun install --frozen-lockfile
bun run build
bun run test:unit -- --run
bun run test:e2e
```

Para los E2E necesitás Chromium instalado mediante Playwright, o `PLAYWRIGHT_CHROMIUM_EXECUTABLE` apuntando a un Chromium disponible. Si falta:

```sh
bunx playwright install chromium
```

> **Bloqueo conocido en este entorno:** los E2E de Playwright no pudieron ejecutarse porque Chromium falla al iniciar sin la biblioteca del sistema `libglib-2.0.so.0` (`libglib-2.0.so.0: cannot open shared object file`). Las pruebas unitarias, `type-check`, `build-only` y el resto de las suites de CubAuth/CubAdmin sí pasan. En una máquina con esa dependencia instalada (o en CI con navegadores Playwright y sus dependencias de sistema, por ejemplo `bunx playwright install --with-deps chromium` en Debian/Ubuntu), corré `bun run test:e2e` antes de publicar el frontend. Las pruebas E2E de cuentas incluyen el modal de suspensión con motivo, pero no se ejecutaron localmente por este bloqueo.

En el proyecto actual de Vercel configurá:

```text
VITE_AUTH_API_URL=https://auth.cubiclauncher.org
```

Publicá la versión nueva del repositorio. `vercel.json` ya contiene el build, las rutas de la SPA y la CSP para las texturas nuevas. Si usás otro hosting estático, publicá `dist/` con fallback a `index.html` y aplicá los mismos headers de seguridad.

## 6. Publicar el panel de administración (`CubAdmin`)

El panel vive en `../CubAdmin` y se publica como su propio Worker en `https://administrator.cubiclauncher.org`, con su propia SPA, API `/api/admin/*`, cookie de sesión y base D1 compartida `cubauth`. Es de código cerrado y no importa ni copia fuentes de CubAuth; solo usa el esquema de `CubAuth/migrations`.

Antes de desplegarlo:

1. Confirmá que `0004_admin_and_bans.sql` ya está aplicada en D1 remota (paso 2).
2. En Discord, confirmá el redirect `https://administrator.cubiclauncher.org/api/admin/auth/callback` (paso 1).
3. Desde `CubAdmin`, cargá el secreto del mismo cliente OAuth (o uno propio si cambiás `DISCORD_CLIENT_ID` en `wrangler.jsonc`) con `bunx wrangler secret put DISCORD_CLIENT_SECRET` o desde el dashboard de Cloudflare en **Workers & Pages → cub-admin → Settings → Variables and Secrets → Add → Secret**. Es el único secreto que necesita el panel; `wrangler deploy` lo conserva.

4. Revisá `wrangler.jsonc`: binding `DB` a `cubauth`, binding `ASSETS` a `./dist`, dominio personalizado `administrator.cubiclauncher.org`, `PUBLIC_URL=https://administrator.cubiclauncher.org`, `DISCORD_CLIENT_ID=1305247641252397059`, `ADMIN_SESSION_TTL_SECONDS=28800` y cron horario `"23 * * * *"`.
5. Compilá, verificá y publicá:

   ```sh
   bun install
   bun run build
   bun run test
   bun run deploy
   ```

`bun run build` ejecuta `vue-tsc`, `tsc` del Worker y el build de Vite. `bun run test` construye `dist/` y corre las pruebas del Worker en Miniflare/D1 con las migraciones reales de `../CubAuth/migrations`, más las pruebas unitarias de la SPA. El cron del Worker limpia sesiones de administrador vencidas, intentos fallidos con más de 90 días y rate limits vencidos. El detalle de rutas, roles, cookies y desarrollo local está en `../CubAdmin/README.md`.

No hace falta cargar `SIGNING_PRIVATE_KEY` ni `CHALLENGE_SECRET` en `CubAdmin`: solo usa `DISCORD_CLIENT_SECRET`.

## 7. Verificación final

1. Entrá a `https://accounts.cubiclauncher.org/login` y elegí **Continuar con Discord**.
2. Autorizá Discord y elegí tu nombre de Minecraft.
3. Al completar el login, abrí **Entrar al launcher** y elegí **Generar token para el launcher**. Copiá el nombre y usá el token como contraseña en el proveedor `https://auth.cubiclauncher.org` del launcher. Podés generar otro desde ese panel cuando lo necesites.
4. Verificá que el mismo token no permita un segundo ingreso y que generar otro invalide el anterior. El vencimiento de una hora corresponde al token de ingreso, no a la sesión ya iniciada.
5. Subí una skin y una capa, comprobá que ambas texturas se sirvan desde `auth.cubiclauncher.org/textures/…` y que el visor 3D muestre la capa seleccionada.
6. Probá **Cerrar todas las sesiones**: deben quedar revocados los accesos de la web y del launcher.
7. Entrá a `https://administrator.cubiclauncher.org/login` con una cuenta owner sembrada. Comprobá el resumen y que las acciones del panel queden en **Auditoría**.
8. Probá un login de Discord que no esté en `admin_users`: debe volver a `/?error=not_allowed` sin cookie de administrador y registrar el intento en **Seguridad** con IP y agente de usuario.
9. Desde el panel, creá una cuenta de prueba, generá un token del launcher (se muestra una sola vez), revocá sesiones/tokens y suspendé la cuenta con un motivo. Al intentar entrar en `accounts.cubiclauncher.org`, el modal accesible debe mostrar el motivo; las sesiones y tokens anteriores deben fallar de inmediato. Reactivá la cuenta y verificá que los tokens viejos siguen siendo inválidos.
10. Con un administrador `mod`, confirmá que no ve **Administradores** ni **Seguridad** y que la API rechaza (`403 Forbidden`) creación/eliminación de cuentas, emisión de tokens y gestión de administradores.

El test de protocolo opcional usa un token recién generado y lo consume:

```sh
CUBAUTH_URL=https://auth.cubiclauncher.org CUBAUTH_USERNAME=TuNombre CUBAUTH_LAUNCHER_TOKEN=TOKEN_RECIEN_GENERADO npm run smoke
```

No publiques ese valor ni guardes el comando en archivos compartidos. El test comprueba ingreso, imposibilidad de reutilizar el token, join/hasJoined, firmas RSA, renovación y revocación.

## Solución de problemas

### Migración de cuentas anteriores

Antes de publicar el Worker con `/migration/verify`, aplicá `npx wrangler d1 migrations apply cubauth --remote` para instalar `0002_legacy_link.sql` y `0003_capes.sql`. Publicá después el Worker y el frontend. Conservá los secrets `SUPABASE_URL`, `SUPABASE_ANON_KEY` y `SUPABASE_SERVICE_ROLE_KEY` durante el período de migración; el login normal sigue usando Discord.

Desde el login, “Vincular mi cuenta anterior” verifica la contraseña vieja y abre Discord. El ticket dura 10 minutos y se consume una sola vez al vincular. La cuenta previa del Discord se reemplaza en una transacción; sus sesiones se revocan. Los conflictos con otro Discord devuelven 409 sin borrar la cuenta actual. Se conserva el UUID de Minecraft, el nombre, la skin y los últimos 20 cambios de nombre disponibles en `cubauth_account` (el RPC viejo limita su respuesta a 20).

Verificación en producción: usar una cuenta antigua de prueba y un Discord de prueba, comprobar UUID, skin, correo e historial; confirmar que la contraseña vieja incorrecta y la reutilización del ticket fallan. No usar cuentas reales ajenas para probar el reemplazo.

- **Discord rechaza el callback:** compará la URL registrada en OAuth2 con `PUBLIC_URL + /discord/callback` (CubAuth) o `PUBLIC_URL + /api/admin/auth/callback` (CubAdmin); deben coincidir exactamente.
- **Error de CORS:** `WEB_ORIGINS` debe contener el origen exacto del frontend, sin ruta. Para varios orígenes, separalos por comas.
- **Falta una tabla o un binding:** verificá `DB`, `SKINS`, el UUID de D1 y que aplicaste la migración con `--remote`, incluida `0004_admin_and_bans.sql`.
- **Error de firma de Minecraft:** verificá que las claves RSA pública y privada coincidan.
- **El panel responde `403 CrossOriginRequest`:** el `Origin` de la petición debe coincidir exactamente con el origen de `PUBLIC_URL` en `CubAdmin/wrangler.jsonc` (o `.dev.vars` en local). Al usar el proxy de Vite, este reescribe el `Origin` al Worker.
- **El panel responde `503 ConfigurationError`:** revisá que `PUBLIC_URL` sea un origen válido sin ruta y que `DISCORD_CLIENT_ID` y el secreto `DISCORD_CLIENT_SECRET` estén presentes en el Worker.
- **Un owner no puede iniciar sesión en el panel:** confirmá que su ID esté en `admin_users` y que la migración 0004 se aplicó; los logins rechazados quedan en `admin_login_failures` con motivo `not_allowlisted`.
- **No se puede cambiar o quitar al último owner:** es una protección intencional; agregá o promové a otro owner primero.

Referencias: [OAuth2 de Discord](https://docs.discord.com/developers/topics/oauth2), [migraciones D1](https://developers.cloudflare.com/d1/reference/migrations/), [transacciones batch de D1](https://developers.cloudflare.com/d1/worker-api/d1-database/).
