const pool = require("./db");

function auditMiddleware() {
  return async function (req, res, next) {
    const startTime = Date.now();

    res.on("finish", async () => {
      const responseTime = Date.now() - startTime;

      const logData = {
        action: req.path,
        status: res.statusCode,
        email: req.body?.email || null,
        email_raw: JSON.stringify(req.body || null),
        ip: req.ip,
        user_agent: req.headers["user-agent"],
        headers: req.headers,
        request_body: JSON.stringify(req.body || null),
        method: req.method,
        protocol: req.protocol,
        response_time: responseTime,
        request_size: req.socket.bytesRead || null,
        user_exists: null,
        user_id: null,
        error_message: null,
        error_stack: null,
        threat_score: 0,
        threats: null,
        reason: null,
      };

      try {
        await pool.query(
          `INSERT INTO audit_logs (
            action, status, email, email_raw, ip, user_agent,
            headers, request_body, user_id, response_time,
            db_query_time, request_size, method, protocol,
            user_exists, error_message, error_stack,
            threat_score, threats, reason
          ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
            $11, $12, $13, $14, $15, $16, $17, $18, $19, $20
          )`,
          [
            logData.action,
            logData.status,
            logData.email,
            logData.email_raw,
            logData.ip,
            logData.user_agent,
            logData.headers,
            logData.request_body,
            logData.user_id,
            logData.response_time,
            null,
            logData.request_size,
            logData.method,
            logData.protocol,
            logData.user_exists,
            logData.error_message,
            logData.error_stack,
            logData.threat_score,
            logData.threats,
            logData.reason,
          ]
        );
      } catch (err) {
        console.error("Erro ao registrar log:", err);
      }
    });

    next();
  };
}

module.exports = { auditMiddleware };
