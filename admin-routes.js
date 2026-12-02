// admin-routes.js
// Uso en tu server.js (después de crear `app`, `pool`, y tus middlewares):
//   require("./admin-routes")(app, { pool, requireAuth, requireAdmin });
// Si no tienes ya un requireAdmin, usa el de abajo (exportado como requireAdmin).
const path = require("path");
const express = require("express");

const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || "")
  .split(",").map(e => e.trim().toLowerCase()).filter(Boolean);

const isAdmin = (user) =>
  !!user?.email && ADMIN_EMAILS.includes(String(user.email).trim().toLowerCase());

const requireAdmin = (req, res, next) =>
  isAdmin(req.user) ? next() : res.status(403).json({ error: "No autorizado." });

module.exports = function mountAdmin(app, { pool, requireAuth, requireAdmin: ra }) {
  const guard = ra || requireAdmin;

  app.get("/admin", requireAuth, guard, (req, res) =>
    res.sendFile(path.join(__dirname, "private", "admin.html"))); // misma carpeta donde está panel.html

  app.get("/api/admin/users", requireAuth, guard, async (req, res) => {
    try {
      const { rows } = await pool.query(
        `SELECT email, credits, created_at AS "createdAt"
           FROM users ORDER BY created_at DESC LIMIT 500`);
      res.json(rows);
    } catch (e) {
      console.error(e);
      res.status(500).json({ error: "Error al leer usuarios." });
    }
  });

  app.post("/api/admin/credits", requireAuth, guard, express.json(), async (req, res) => {
    const email = String(req.body.email || "").trim().toLowerCase();
    const amount = parseInt(req.body.amount, 10);
    if (!email || !Number.isInteger(amount) || amount === 0 || Math.abs(amount) > 10000)
      return res.status(400).json({ error: "Datos no válidos." });
    try {
      const { rows } = await pool.query(
        `UPDATE users SET credits = GREATEST(credits + $2, 0)
          WHERE lower(email) = lower($1) RETURNING email, credits`,
        [email, amount]);
      if (!rows[0]) return res.status(404).json({ error: "Usuario no encontrado." });
      res.json(rows[0]);
    } catch (e) {
      console.error(e);
      res.status(500).json({ error: "Error al actualizar créditos." });
    }
  });
};

module.exports.isAdmin = isAdmin;
module.exports.requireAdmin = requireAdmin;
