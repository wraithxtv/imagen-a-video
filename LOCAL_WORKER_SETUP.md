# Worker local KRYVEX + ComfyUI

El worker abre conexiones HTTPS salientes a KRYVEX y consulta trabajos pendientes. ComfyUI debe seguir escuchando solo en `127.0.0.1:8188`; el worker rechaza cualquier dirección ComfyUI que no sea loopback. No se necesita dominio, túnel, regla del router ni puerto público.

## Activar la API local

En las variables del servicio Render `imagen-a-video`, añade:

- `LOCAL_COMFY_ENABLED=true`
- `LOCAL_WORKER_TOKEN`: un secreto aleatorio largo, creado por ti y compartido solo entre Render y el PC.
- `LOCAL_VIDEO_CREDIT_COST`: opcional para cuentas no administradoras. La cuenta listada en `ADMIN_EMAILS` no consume créditos; si no es administradora, el endpoint exige este valor y descuenta créditos al crear el trabajo. Si ComfyUI informa de un fallo, los devuelve.

Puedes crear el token localmente en PowerShell con:

```powershell
[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
```

No pongas el token en GitHub, en el navegador ni en este chat. El servicio Render despliega automáticamente al actualizar `main`; configura las variables solo al aprobar el despliegue del código preparado.

## Ejecutar en Windows

El worker lee la configuración local de `.env.local-worker`, un archivo excluido de Git. En esa carpeta guarda:

```dotenv
KRYVEX_BASE_URL=https://imagen-a-video.onrender.com
LOCAL_WORKER_TOKEN=<el-mismo-secreto-configurado-en-Render>
COMFYUI_URL=http://127.0.0.1:8188
```

Después, con ComfyUI abierto, ejecuta `npm run worker` desde la carpeta del proyecto.

El proceso usa el flujo API de la generación MiniMax H3 completada que encuentre en el historial de ComfyUI, reemplaza la imagen de entrada y envía el MP4 terminado a KRYVEX. El panel mantiene la sesión del usuario, y el historial y la descarga validan que el vídeo pertenezca a esa cuenta.

## Límites de la prueba inicial

- Se aceptan imágenes de hasta 8 MB y MP4 de hasta 25 MB.
- El MP4 se guarda como `BYTEA` en la base de datos configurada en `DATABASE_URL`; elimina los resultados de prueba desde el historial/DB si el almacenamiento empieza a crecer.
- Las ejecuciones locales admiten hasta 15 segundos. El worker procesa un trabajo cada vez.
- Render en el plan gratuito puede tardar en despertar. Mientras el worker consulta trabajos, puede mantener la app activa y consumir horas gratuitas.
