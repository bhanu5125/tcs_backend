const express = require("express");
const mysql = require("mysql2");
const db = require('./db');
const cors = require('cors');
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const app = express();
const PORT = 9000;
// Required because this app runs behind a reverse proxy. Without it req.ip is
// the proxy's address for EVERY request, which would make the login rate
// limiter below count all users into a single bucket and lock everyone out
// after 50 failed attempts from anyone. If this app is ever served directly
// (no proxy), set this to false instead.
app.set('trust proxy', 1);
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ limit: "10mb", extended: true }));
const ExcelJS = require('exceljs');
const JWT_SECRET = "your-secret-key";
app.use(cors({
  origin: ['http://localhost:5174', 'http://localhost:5173', 'https://tcs.trafficcounting.com'],
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'x-secret-key'],
  credentials: true
}));

// =====================================================================
// Security headers, role constants and helpers (ported from the dev branch).
// Everything below is additive - it is only consumed by verifyToken and by
// the new /api/jms/* and /api/tss/* routes at the bottom of this file.
// =====================================================================
// Baseline security headers (helmet-equivalent, no extra dependency).
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});

// =====================================================
// Role Constants (mirrored from HTPL UserBiz.cs)
// =====================================================
const ROLES = {
  ADMIN: { id: 1, key: 'admin', label: 'ADMIN' },
  HTPL_ADMIN: { id: 2, key: 'htpl_admin', label: 'Job Admin' }, // formerly "HTPL Admin" - relabeled, permissions unchanged
  HTPL_USER: { id: 3, key: 'htpl_user', label: 'HTPL USER' },
  CLIENT: { id: 4, key: 'client', label: 'CLIENT' },
  GROUP: { id: 5, key: 'group', label: 'GROUP' },
  STAFF_ADMIN: { id: 6, key: 'staff_admin', label: 'Staff Admin' },
};

const ROLE_MAP = {
  1: 'admin',
  2: 'htpl_admin',
  3: 'htpl_user',
  4: 'client',
  5: 'group',
  6: 'staff_admin',
};

// Role-based access middleware
const requireRole = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.userRole || !allowedRoles.includes(req.userRole)) {
      return res.status(403).json({ message: "Insufficient permissions" });
    }
    next();
  };
};


// =====================================================
// Security helpers & middleware
// =====================================================
// NOTE: the generic "/get/:table" route was removed — it exposed every table
// (users, salaries, bank details, encryption keys) to any caller. All data
// access now goes through specific, authenticated, stored-procedure routes.

// Role groupings for requireRole(...)
const ROLES_STAFF = ['admin', 'htpl_admin', 'htpl_user'];        // staff add/update
const ROLES_PAYROLL = ['admin'];                                 // salary / payroll
const ROLES_ATTENDANCE_WRITE = ['admin', 'htpl_admin', 'staff_admin', 'group'];  // edit attendance
const ROLES_JOB_WRITE = ['admin', 'htpl_admin', 'htpl_user', 'staff_admin'];    // job mutations
const ROLES_MANAGE_REFDATA = ['admin'];                          // clients / job types / location types (Job Administration - admin only)

// Generic DB error responder: log full detail on the server, return a generic
// message to the client (no schema / stored-procedure details leaked).
const dbError = (res, err, context) => {
  if (context) console.error(context, err && err.message ? err.message : err);
  return res.status(500).json({ error: 'A server error occurred. Please try again.' });
};

// The reference-data procedures raise SQLSTATE '45000' for validation the
// operator can act on ("already exists", "not found"). Those messages are
// authored in reference_data_procedures.sql, not built from user input, so
// they are safe to return; anything else falls through to the generic 500.
const refDataError = (res, err, context) => {
  if (err && err.sqlState === '45000') {
    const message = err.sqlMessage || err.message || 'Invalid request';
    return res.status(/not found/i.test(message) ? 404 : 409).json({ error: message });
  }
  return dbError(res, err, context);
};

// Simple in-memory fixed-window rate limiter (per IP + key prefix).
const rateBuckets = new Map();
const rateLimit = ({ windowMs, max, keyPrefix }) => (req, res, next) => {
  const ip = req.ip || req.connection?.remoteAddress || 'unknown';
  const key = `${keyPrefix}:${ip}`;
  const now = Date.now();
  const rec = rateBuckets.get(key);
  if (!rec || now > rec.reset) {
    rateBuckets.set(key, { count: 1, reset: now + windowMs });
    return next();
  }
  rec.count += 1;
  if (rec.count > max) {
    res.setHeader('Retry-After', String(Math.ceil((rec.reset - now) / 1000)));
    return res.status(429).json({ message: 'Too many attempts. Please try again later.' });
  }
  next();
};
const loginRateLimit = rateLimit({ windowMs: 15 * 60 * 1000, max: 50, keyPrefix: 'login' });

// For client-role users, force the requested clientId to one they own.
// Returns the effective clientId string, or null if the request is not allowed.
const scopeClientId = (req, requestedClientId) => {
  if (req.userRole !== 'client') return String(requestedClientId ?? '0');
  const owned = (req.clientIds || []).map(String);
  const requested = requestedClientId != null ? String(requestedClientId) : '';
  if (!requested || requested === '0') {
    return owned.length > 0 ? owned[0] : null;
  }
  return owned.includes(requested) ? requested : null;
};


// Get Staff Data with Department Mapping
app.get("/api/getstaff", (req, res) => {
  const query = `
    SELECT
      s.SId,
      s.Code,
      s.FirstName,
      s.LastName,
      s.Guardian,
      s.Address,
      s.PrimaryPhone,
      s.SecondaryPhone,
      CASE
          WHEN s.IsActive = BINARY 0x01 THEN 'InActive'
          ELSE 'Active'
      END AS IsActive,
      s.StaffType,
      s.DeptId,
      d.DeptName,
      s.CreatedDate,
      s.ModifiedDate,
      s.CreatedBy,
      s.ModifiedBy
    FROM staff s
    JOIN department d ON s.DeptId = d.ID;
  `;

  db.query(query, (err, results) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    res.json(results);
  });
});

const formatDateForMySQL = (date) => {
  if (!date) return null;

  // If already in YYYY-MM-DD format, return as-is
  if (typeof date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return date;
  }

  // If ISO string (e.g., "2020-01-06T00:00:00.000Z"), extract date part
  if (typeof date === 'string' && date.includes('T')) {
    return date.split('T')[0];
  }

  // Otherwise parse and format
  const d = new Date(date);
  const year = d.getFullYear();
  const month = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');

  return `${year}-${month}-${day}`;
};

// API to handle form submission
app.post("/api/submit-form", (req, res) => {
  const { tblsourcebk, staff } = req.body;

  console.log("Received body:", req.body);

  // Validate required fields - you can add more robust validation as needed
  if (
    !staff.FirstName ||
    !staff.LastName ||
    !staff.PrimaryPhone ||
    !staff.DeptId ||
    !tblsourcebk.Bank_Acc_No
  ) {
    return res.status(400).json({ error: "Missing required fields" });
  }

  // Prepare CALL statement with parameters
  const callProcedure = `
    CALL sp_AddStaff(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, @pSId);
    SELECT @pSId as StaffId;
  `;

  // Map input fields properly, using safe fallbacks where necessary
  const procedureParams = [
    staff.FirstName,
    staff.LastName,
    staff.Guardian || "",
    staff.Address || "",
    staff.PrimaryPhone,
    staff.SecondaryPhone || "",
    staff.StaffType === 0 ? null : staff.StaffType ,
    staff.DeptId,
    1, // CreatedBy, adjust accordingly
    1, // ModifiedBy, adjust accordingly
    tblsourcebk.Bank_Acc_No,
    tblsourcebk.Bank_Name || "",
    tblsourcebk.Branch || "", // Added Branch from tblsourcebk for completeness
    tblsourcebk.IFSC_Code || "",
    tblsourcebk.Aadhar_Number || "",
    tblsourcebk.DOJ ? formatDateForMySQL(tblsourcebk.DOJ) : null,
    tblsourcebk.Otherinfo || "", // Passing Otherinfo if provided
  ];
  console.log(procedureParams);

  db.query(callProcedure, procedureParams, (err, results) => {
    if (err) {
      console.error("Error calling stored procedure:", err);
      return res.status(500).json({ error: "Failed to execute stored procedure" });
    }

    // The results array: first element is result of CALL, second is SELECT @pSId
    const staffIdResult = results[1]; // Second result set contains SELECT @pSId
    const returnedStaffId = staffIdResult[0]?.StaffId;

    if (returnedStaffId === 10000) {
      return res.status(400).json({ error: "Staff already exists" });
    }

    // Auto-initialize attendance for new staff joining mid-month
    const dojStr = tblsourcebk.DOJ;
    if (dojStr && returnedStaffId) {
      try {
        const dojDate = new Date(dojStr);
        const joinDay = dojDate.getDate();
        const joinMonth = dojDate.getMonth() + 1;
        const joinYear = dojDate.getFullYear();

        // If joining mid-month (not on the 1st), mark earlier days as absent
        if (joinDay > 1) {
          db.query('CALL sp_InitAttendanceForNewStaff(?, ?, ?, ?)',
            [returnedStaffId, joinYear, joinMonth, joinDay], (initErr) => {
            if (initErr) {
              console.error('Auto-init attendance error (non-critical):', initErr);
            } else {
              console.log(`Auto-initialized attendance for staff ${returnedStaffId}: days 1-${joinDay - 1} marked absent`);
            }
          });
        }
      } catch (dateErr) {
        console.error('Date parsing error for attendance init:', dateErr);
      }
    }

    return res.status(200).json({
      message: "Staff added successfully",
      staffId: returnedStaffId,
    });
  });
});

app.get("/api/get-staff/:code", (req, res) => {
  const { code } = req.params;

  const query = `CALL sp_GetStaffDetailsByCode(?);`;

  db.query(query, [code], (err, results) => {
    if (err) return res.status(500).json({ error: "Database error" });
    if (results[0].length === 0) return res.status(404).json({ error: "Not found" });

    const staffData = results[0][0];

    const responseData = {
      staff: {
        Code: staffData.Code,
        FirstName: staffData.FirstName,
        LastName: staffData.LastName,
        Guardian: staffData.Guardian,
        Address: staffData.Address,
        PrimaryPhone: staffData.PrimaryPhone,
        SecondaryPhone: staffData.SecondaryPhone,
        IsActive: staffData.IsActive,
        DeptId: staffData.DeptID,
        StaffType: staffData.StaffType,
        DOJ: staffData.DOJ ? formatDateForMySQL(staffData.DOJ) : null,
        DOR: staffData.DOR ? formatDateForMySQL(staffData.DOR) : null
      },
      tblsourcebk: {
        Aadhar_Number: staffData.Aadhar,
        Bank_Acc_No: staffData.AcctNo,
        Bank_Name: staffData.BankName,
        IFSC_Code: staffData.IFSC,
        Branch: staffData.Branch
      },
      resignationReason: staffData.ResignationReason
    };

    res.json(responseData);
  });
});

// Add date formatting helper
function formatDateForFrontend(date) {
  return new Date(date).toISOString().split('T')[0];
}

const generateReport = async (res, data, columns, filename) => {
  const workbook = new ExcelJS.Workbook();
  const worksheet = workbook.addWorksheet('SalReport');

  worksheet.columns = columns;
  data.forEach(row => worksheet.addRow(row));

  res.setHeader('Content-Type',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition',
    `attachment; filename=${filename}-${Date.now()}.xlsx`);

  await workbook.xlsx.write(res);
  res.end();
};

app.get('/api/export-salary', (req, res) => {
  const { pKey, pDeptId, pYear, pMonth, pPEVal } = getParams(req);

  db.query("CALL sp_GenSalReport(?, ?, ?, ?, ?)",
    [pKey, pDeptId, pYear, pMonth, pPEVal],
    async (error, results) => {
      if (error) return handleError(res, error);

      const workbook = new ExcelJS.Workbook();
      const worksheet = workbook.addWorksheet('SalReport');

      // Set columns
      worksheet.columns = [
        { header: 'SNo', key: 'SNo' },
        { header: 'Code', key: 'Code' },
        { header: 'Name', key: 'Name' },
        { header: 'Salary', key: 'Salary' },
        { header: 'Absent', key: 'Absent' },
        { header: 'LOP', key: 'LOP' },
        { header: 'Gross Salary', key: 'GrossSal' },
        { header: 'Basic', key: 'Basic' },
        { header: 'HRA', key: 'HRA' },
        { header: 'Others', key: 'Others' },
        { header: 'PF', key: 'PF' },
        { header: 'ESI', key: 'ESI' },
        { header: 'Prof Tax', key: 'ProfTax' },
        { header: 'OT (In Days)', key: 'OT' },
        { header: 'OT Amount', key: 'OTAMOUNT' },
        { header: 'Bonus', key: 'Bonus' },
        { header: 'TDS', key: 'TDS' },
        { header: 'Net Salary', key: 'NetSal' }
      ];

      // Add data
      results[0].forEach(row => {
        worksheet.addRow({
          SNo: row.SNo,
          Code: row.Code,
          Name: row.Name,
          Salary: row.Salary,
          Absent: row.Absent,
          LOP: row.LOP,
          GrossSal: row.GrossSal,
          Basic: row.Basic,
          HRA: row.HRA,
          Others: row.Others,
          PF: row.PF,
          ESI: row.ESI,
          ProfTax: row.ProfTax,
          OT: row.OT,
          OTAMOUNT: row.OTAMOUNT,
          Bonus: row.Bonus,
          TDS: row.TDS,
          NetSal: row.NetSal
        });
      });

      // Set headers
      res.setHeader(
        'Content-Type',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      );
      res.setHeader(
        'Content-Disposition',
        `attachment; filename=HTPLSalReport-${new Date().getTime()}.xlsx`
      );

      // Send the file
      await workbook.xlsx.write(res);
      res.end();
  });
});

app.get('/api/export-bank', (req, res) => {
  const { pKey, pDeptId, pYear, pMonth, pPEVal } = getParams(req);
  console.log("Bank");

  db.query("CALL sp_GenSalReport(?, ?, ?, ?, ?)",
    [pKey, pDeptId, pYear, pMonth, pPEVal],
    async (error, results) => {
      if (error) return handleError(res, error);

      const bankColumns = [
        { header: 'SNo', key: 'SNo' },
        { header: 'IFSC', key: 'IFSC' },
        { header: 'Account No', key: 'AcctNo' },
        { header: 'Name', key: 'Name' },
        { header: 'Net Salary', key: 'NetSal' },
      ];

      await generateReport(res, results[0], bankColumns, 'HTPLSalBankReport');
  });
});

// Helper functions
const getParams = (req) => ({
  pKey: req.query.pKey,
  pDeptId: parseInt(req.query.deptId) || 0,
  pYear: parseInt(req.query.year) || new Date().getFullYear(),
  pMonth: parseInt(req.query.month) || new Date().getMonth() + 1,
  pPEVal: parseInt(req.query.pPEVal) ?? 1,
});

const handleError = (res, error) => {
  console.error("Database error:", error);
  res.status(500).json({ error: "Failed to generate report" });
};

app.get("/api/get-salary", (req, res) => {
  const pKey = req.query.pKey;
  const did = 0;

  db.query("CALL sp_GetStaffSalary(?, ?)", [pKey, did], (error, results) => {
    if (error) {
      console.error("Error executing stored procedure:", error);
      return res.status(500).json({ error: "Database error" });
    }
    res.json(results[0]);
});
});

app.get('/api/get-payslip', async (req, res) => {
  try {
    const deptId = req.query.did || 0;
    const pYear = req.query.year || new Date().getFullYear();
    const pMonth = req.query.month || new Date().getMonth() + 1;

   db.query('CALL sp_GetStaffPaySlips(?, ?, ?)', [deptId, pYear, pMonth] , (error, results) => {
    if (error) {
      console.error("Error calling sp_GetStaffPaySlips:", error);
      return res.status(500).json({ error: "Database error" });
    }
    res.json(results[0]);
    });

  } catch (error) {
    console.error('Error fetching salary data:', error)
    res.status(500).json({ error: 'Internal Server Error' });
  }
});

app.put("/api/update-salaries", (req, res) => {
  const { pKey, employees } = req.body;
  const expectedKey = pKey;

  if (!Array.isArray(employees) || employees.length === 0) {
    return res.status(400).json({ success: false, error: "No employee records provided" });
  }

  db.getConnection((err, connection) => {
    if (err) {
      console.error("Connection error:", err);
      return res.status(500).json({ success: false, error: "Failed to connect to database" });
    }

    connection.beginTransaction(err => {
      if (err) {
        connection.release();
        console.error("Transaction error:", err);
        return res.status(500).json({ success: false, error: "Transaction error" });
      }

      connection.query("TRUNCATE TABLE updatedsalrecords", (err) => {
        if (err) {
          return connection.rollback(() => {
            connection.release();
            console.error("TRUNCATE error:", err);
            res.status(500).json({ success: false, error: "Database error during TRUNCATE" });
          });
        }

        const values = employees.map(employee => [
          employee.SalId,
          employee.StaffId,
          employee.Salary,
          employee.Pf_ESIon || 0,
          employee.TDS || 0,
        ]);

        const insertQuery = `
          INSERT INTO updatedsalrecords
            (SalId, StaffId, Salary, Pf_ESIon, TDS)
          VALUES ?
        `;

        connection.query(insertQuery, [values], (err, insertResult) => {
          if (err) {
            return connection.rollback(() => {
              connection.release();
              console.error("INSERT error:", err);
              res.status(500).json({ success: false, error: "Database error during INSERT" });
            });
          }

          connection.query("CALL sp_UpdateStaffSalary(?)", [expectedKey], (err, procResults) => {
            if (err) {
              return connection.rollback(() => {
                connection.release();
                console.error("Procedure error:", err);
                res.status(500).json({ success: false, error: "Database error during procedure execution" });
              });
            }

            connection.commit(err => {
              if (err) {
                return connection.rollback(() => {
                  connection.release();
                  console.error("Commit error:", err);
                  res.status(500).json({ success: false, error: "Database error during commit" });
                });
              }

              connection.release();
              res.json({
                success: true,
                message: "Salaries updated successfully",
                affectedRows: insertResult.affectedRows,
                updatedData: procResults[0]
              });
            });
          });
        });
      });
    });
  });
});


app.get('/api/get-report', (req, res) => {
  const pKey = req.query.pKey;
  const pDeptId = parseInt(req.query.deptId) || 0;
  const pYear = parseInt(req.query.year) || new Date().getFullYear();
  const pMonth = parseInt(req.query.month) || (new Date().getMonth() + 1);
  const pPEVal = parseInt(req.query.pPEVal) ?? 1;
  console.log(pPEVal);

  const sql = "CALL sp_GenSalReport(?, ?, ?, ?, ?)";
  db.query(sql, [pKey, pDeptId, pYear, pMonth, pPEVal], (error, results) => {
      if (error) {
          console.error("Error executing stored procedure:", error);
          return res.status(500).json({ error: "Database error" });
      }
      //console.log(results[0][0])
      // Return the final SELECT result (usually the last result set)
      res.json(results[0]);
  });
});

app.get("/api/get-salary-calc", (req, res) => {
  const query = `
    SELECT * FROM salcals
  `;
  db.query(query, (err, results) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json(results);
  });
});

// Declared as a hoisted function (not const) so route blocks placed earlier in
// the file can reference it without a temporal-dead-zone ReferenceError at startup.
//
// Unchanged for existing routes: req.userId is still set exactly as before.
// The extra req.* fields are additive and only read by the new /api/jms/* and
// /api/tss/* routes.
function verifyToken(req, res, next) {
  const token = req.headers["authorization"]?.split(" ")[1];

  if (!token) {
    return res.status(403).json({ message: "No token provided" });
  }

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(401).json({ message: "Unauthorized" });
    }

    req.userId = decoded.userId;
    req.userRole = decoded.role;
    req.userGroupId = decoded.userGroupId;
    req.userSource = decoded.userSource;
    req.clientIds = decoded.clientIds || [];
    next();
  });
}


// POST /api/login
//
// Ported from the dev branch so the token carries the role claims that every
// /api/jms/* and /api/tss/* route needs. Two deliberate differences from dev:
//
//   1. DUAL SOURCE. dev reads users_JMS only. Prod's accounts live in `user`,
//      so this tries users_JMS first and falls back to `user` when the
//      procedure errors (DB migration not applied yet) or returns no row.
//      Nobody can be locked out, and the backend is safe to deploy either
//      before or after the database migration.
//
//   2. JWT_SECRET is prod's existing value, so tokens issued before this
//      deploy stay valid and nobody is logged out.
//
// Response shape is a SUPERSET of what prod returned before - authToken and
// user.{userId,username} are unchanged, everything else is added. The current
// production frontend passes response.data.user through wholesale, so the
// extra fields are inert until the new frontend ships.
app.post("/api/login", loginRateLimit, async (req, res) => {
  const { username, password, passwordHash } = req.body;

  // Direct-login links (/login?login=<user>&pass=<SHA1 hash>) send the stored
  // SHA1 hash instead of the plain password, as HTPL Login.aspx did. Only a
  // well-formed 40-hex-char value is considered.
  const isHashLogin = !password && typeof passwordHash === 'string' && /^[0-9a-fA-F]{40}$/.test(passwordHash);

  if (!username || (!password && !isHashLogin)) {
    return res.status(400).json({ message: "Username and password are required" });
  }

  const invalid = () => res.status(400).json({ message: "Invalid username or password" });

  const finish = async (user, source) => {
    try {
      // A row with a NULL/empty password can never authenticate. Guarded so it
      // returns "invalid credentials" rather than throwing on .startsWith().
      if (!user.Password) return invalid();

      // Support both bcrypt (current) and legacy SHA1 (ported HTPL accounts)
      let isMatch = false;
      const isBcrypt = user.Password.startsWith('$2a$') || user.Password.startsWith('$2b$') || user.Password.startsWith('$2y$');
      if (isHashLogin) {
        // Hash login is restricted to CLIENT accounts (UserGroupId 4). The
        // stored hash becomes a password-equivalent here, and DB dumps holding
        // every user's hash exist - so admin/staff accounts must never be
        // reachable this way. bcrypt-stored passwords can't match either.
        if (Number(user.UserGroupId) !== 4 || isBcrypt) return invalid();
        const crypto = require('crypto');
        const given = Buffer.from(passwordHash.toUpperCase());
        const stored = Buffer.from(String(user.Password).toUpperCase());
        isMatch = given.length === stored.length && crypto.timingSafeEqual(given, stored);
      } else if (isBcrypt) {
        isMatch = await bcrypt.compare(password, user.Password);
      } else {
        const crypto = require('crypto');
        const sha1Hash = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
        isMatch = sha1Hash === String(user.Password).toUpperCase();
      }

      if (!isMatch) return invalid();

      const role = ROLE_MAP[user.UserGroupId] || 'user';
      const clientIds = user.clientIds ? String(user.clientIds).split(',').map(Number) : [];

      const token = jwt.sign(
        {
          userId: user.UserId,
          role: role,
          userGroupId: user.UserGroupId,
          clientIds: clientIds,
          userSource: source,
        },
        JWT_SECRET,
        { expiresIn: "8h" }
      );

      // Update last login against whichever table the account came from
      if (source === 'jms') {
        db.query("CALL sp_UpdateLastLoginJMS(?)", [user.UserId], (e) => {
          if (e) console.error("Error updating LastLoginDate (JMS):", e.message);
        });
      } else {
        db.query("UPDATE user SET LastLoginDate = NOW(6) WHERE UserId = ?", [user.UserId], (e) => {
          if (e) console.error("Error updating LastLoginDate (legacy):", e.message);
        });
      }

      const userData = {
        userId: user.UserId,
        username: user.Username,
        role: role,
        userGroupId: user.UserGroupId,
        roleName: user.RoleName,
        clientIds: clientIds,
      };

      // Group-role users also carry their group, used by the JMS/TSS screens
      if (user.UserGroupId === 5) {
        return db.query("CALL SP_GetUserGroup(?)", [user.UserId], (groupErr, groupCall) => {
          const groupResults = groupErr ? [] : (groupCall[0] || []);
          if (groupResults.length > 0) {
            userData.groupId = groupResults[0].group_id;
            userData.groupName = groupResults[0].group_name;
            userData.isLeader = groupResults[0].is_leader === 1;
          }
          res.status(200).json({ authToken: token, user: userData });
        });
      }

      return res.status(200).json({ authToken: token, user: userData });
    } catch (e) {
      console.error("Login error:", e);
      return res.status(500).json({ message: "Server error" });
    }
  };

  // Fallback path: the account exists only in the legacy `user` table, or the
  // JMS identity tables are not present yet. Logged so the frequency is visible;
  // it should trend to zero once users_JMS is seeded.
  const legacyLogin = (why) => {
    console.warn('[login-fallback] %s (username=%s)', why, username);
    db.query(
      "SELECT UserId, Username, Password, UGId AS UserGroupId, " +
      "  (SELECT UserGroup FROM usergroup g WHERE g.UGId = u.UGId) AS RoleName, " +
      "  NULL AS clientIds " +
      "FROM user u WHERE Username = ?",
      [username],
      (fbErr, fbRows) => {
        if (fbErr) {
          console.error("Login error (legacy lookup):", fbErr.message);
          return res.status(500).json({ message: "Server error" });
        }
        if (!fbRows || fbRows.length === 0) return invalid();
        return finish(fbRows[0], 'user');
      }
    );
  };

  db.query("CALL sp_GetUserForLogin(?)", [username], (err, callResults) => {
    if (err) return legacyLogin('sp_GetUserForLogin unavailable: ' + err.code);
    const rows = (callResults && callResults[0]) || [];
    if (rows.length === 0) return legacyLogin('no users_JMS row');
    return finish(rows[0], 'jms');
  });
});

// Get all user groups
app.get("/api/get-usergroups", (req, res) => {
  db.query("SELECT UGId, UserGroup, `Desc` FROM usergroup ORDER BY UGId", (err, results) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json(results);
  });
});

// Get all users
app.get("/api/get-users", (req, res) => {
  const query = "CALL SP_GetUsers()";

  db.query(query, (err, results) => {
    if (err) {
      return res.status(500).json({ error: "Database error", details: err });
    }

    // MySQL stored procedures return results inside an array (results[0])
    res.json(results[0]);
  });
});


// Get user by ID
app.get("/api/get-user/:uid", (req, res) => {
  const { uid } = req.params;
  const query = `
    SELECT Username FROM user WHERE UserId = ?
  `;
  db.query(query, [uid], (err, results) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json(results[0]);
  });
});

// Update user group, username, active status (calls sp_UpdateUser)
app.put("/api/update-user/:uid", async (req, res) => {
  const { uid } = req.params;
  const { username, ugId, isActive, password } = req.body;

  if (!username || ugId == null) {
    return res.status(400).json({ error: "username and ugId are required" });
  }

  try {
    const hashedPassword = password ? await bcrypt.hash(password, 10) : null;
    db.query(
      "CALL sp_UpdateUser(?, ?, ?, ?, ?)",
      [username, hashedPassword, ugId, isActive ?? 1, uid],
      (err) => {
        if (err) {
          console.error("Error updating user:", err);
          return res.status(500).json({ error: "Database error" });
        }
        res.json({ success: true, message: "User updated successfully" });
      }
    );
  } catch (err) {
    console.error("Update user error:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// Generate JWT for password change
app.post("/api/generate-token", (req, res) => {
  const { UserId } = req.body; // Use UserId instead of uid
  const token = jwt.sign({ userId: UserId }, "your-secret-key", { expiresIn: "1h" });
  res.json({ token });
});

// GET /user/profile
//
// This is the session-restore endpoint: the frontend calls it on every page
// load/refresh and puts the result straight into auth context. It therefore has
// to return the SAME shape as /api/login, or a refresh silently downgrades the
// user (role disappears -> admin guards fail closed -> user is trapped on the
// dashboard with an empty menu).
//
// Response is a strict SUPERSET of what prod returned before: userId and
// username are unchanged, everything else is added. The current production
// frontend reads only userId/username and passes the object through wholesale,
// so the extra fields are inert until the new frontend ships.
//
// Dual-source, mirroring /api/login: prefer users_JMS, fall back to the legacy
// `user` table when the JMS procedure is unavailable or has no row.
app.get("/user/profile", verifyToken, async (req, res) => {
  const userId = req.userId;

  const respond = (user, groupExtras) => {
    const role = ROLE_MAP[user.UserGroupId] || 'user';
    const userData = {
      userId: user.UserId,
      username: user.Username,
      role: role,
      userGroupId: user.UserGroupId,
      roleName: user.RoleName,
      clientIds: user.clientIds ? String(user.clientIds).split(',').map(Number) : [],
      ...(groupExtras || {}),
    };
    return res.status(200).json({ user: userData });
  };

  // Group-role users also carry their group, used by the JMS/TSS screens
  const withGroup = (user) => {
    if (user.UserGroupId !== 5) return respond(user);
    return db.query("CALL SP_GetUserGroup(?)", [user.UserId], (groupErr, groupCall) => {
      const rows = groupErr ? [] : (groupCall[0] || []);
      if (rows.length === 0) return respond(user);
      return respond(user, {
        groupId: rows[0].group_id,
        groupName: rows[0].group_name,
        isLeader: rows[0].is_leader === 1,
      });
    });
  };

  const legacyProfile = (why) => {
    console.warn('[profile-fallback] %s (userId=%s)', why, userId);
    db.query(
      "SELECT UserId, Username, UGId AS UserGroupId, " +
      "  (SELECT UserGroup FROM usergroup g WHERE g.UGId = u.UGId) AS RoleName, " +
      "  NULL AS clientIds " +
      "FROM user u WHERE UserId = ?",
      [userId],
      (err, results) => {
        if (err) {
          console.error("Error fetching user profile (legacy):", err.message);
          return res.status(500).json({ message: "Server error" });
        }
        if (!results || results.length === 0) {
          return res.status(404).json({ message: "User not found" });
        }
        return withGroup(results[0]);
      }
    );
  };

  try {
    db.query("CALL sp_GetUserProfileJMS(?)", [userId], (err, callResults) => {
      if (err) return legacyProfile('sp_GetUserProfileJMS unavailable: ' + err.code);
      const rows = (callResults && callResults[0]) || [];
      if (rows.length === 0) return legacyProfile('no users_JMS row');
      return withGroup(rows[0]);
    });
  } catch (error) {
    console.error("Error fetching user profile:", error);
    return res.status(500).json({ message: "Server error" });
  }
});

// Update password (protected by JWT)
app.post("/api/update-password", verifyToken, async (req, res) => {
  const userId = req.userId; // Get the user ID from the token
  const { password } = req.body;
  //console.log(userId)

  try {
    // Hash the new password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Update the password in the database
    const query = "UPDATE user SET Password = ? WHERE UserId = ?";
    db.query(query, [hashedPassword, userId], (err, results) => {
      if (err) {
        console.error("Database error:", err);
        return res.status(500).json({ error: "Database error" });
      }

      // Check if the password was updated
      if (results.affectedRows === 0) {
        return res.status(404).json({ error: "User not found" });
      }

      res.status(200).json({ success: true });
    });
  } catch (error) {
    console.error("Error updating password:", error);
    res.status(500).json({ error: "Server error" });
  }
});

app.put("/api/update-salary-calc/", (req, res) => {
  const { Basic, HRA, PF, ESI, TotalDays } = req.body;
  const query = `
    UPDATE salcals
    SET Basic = ?, HRA = ?, PF = ?, ESI = ?, TotalDays = ?
  `;
  db.query(query, [Basic, HRA, PF, ESI, TotalDays], (err, results) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json({ message: "Payroll updated successfully" });
  });
});

app.put("/api/update-staff/:code", async (req, res) => {
  const { code } = req.params;
  const { tblsourcebk, staff, resignationReason } = req.body;

  try {
    // Get department name
    const [deptResult] = await db.promise().query(
      'SELECT DeptName FROM department WHERE ID = ?',
      [staff.DeptId]
    );

    // Previous active state, used below to detect a mid-month rejoin
    const [prevStaffResult] = await db.promise().query(
      'SELECT (IsActive + 0) AS IsActive FROM staff WHERE Code = ?',
      [code]
    );
    const wasInactive = prevStaffResult[0]?.IsActive === 0;

    // AUTO-SET IsActive based on termination date
    const isActive = staff.DOR ? 0 : (staff.IsActive ?? 1);

    // StaffType (group A-I) only applies to dept 3; clear it for all other depts
    const staffType = staff.DeptId === 3 ? (staff.StaffType || null) : null;

    const params = [
      code, // pCode
      staff.FirstName,
      staff.LastName,
      staff.Guardian,
      staff.Address,
      staff.PrimaryPhone,
      staff.SecondaryPhone,
      staffType,
      isActive, // Use computed isActive instead of staff.IsActive
      1, // ModifiedBy
      staff.DeptId,
      deptResult[0]?.DeptName || '', // pDeptName
      tblsourcebk.Bank_Acc_No,
      tblsourcebk.Bank_Name,
      tblsourcebk.Branch,
      tblsourcebk.IFSC_Code,
      tblsourcebk.Aadhar_Number,
      staff.DOJ ? formatDateForMySQL(staff.DOJ) : null,
      staff.DOR ? formatDateForMySQL(staff.DOR) : null,
      resignationReason || null,
      tblsourcebk.Otherinfo || null,
    ];

    const query = `CALL sp_UpdateStaffByCode(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, @pSuccess);
                   SELECT @pSuccess AS pSuccess;`;

    const [results] = await db.promise().query(query, params);
    const pSuccess = results[1][0].pSuccess;

    if (pSuccess === 1) {
      // Auto-initialize attendance for relieving staff (DOR set mid-month)
      if (staff.DOR) {
        try {
          const dorDate = new Date(staff.DOR);
          const relieveDay = dorDate.getDate();
          const relieveMonth = dorDate.getMonth() + 1;
          const relieveYear = dorDate.getFullYear();

          // Get the staff SId from code
          const [staffResult] = await db.promise().query(
            'SELECT SId FROM staff WHERE Code = ?', [code]
          );
          const staffId = staffResult[0]?.SId;

          if (staffId) {
            const daysInMonth = new Date(relieveYear, relieveMonth, 0).getDate();
            // If relieving mid-month (not on last day), mark remaining days as absent
            if (relieveDay < daysInMonth) {
              await db.promise().query('CALL sp_InitAttendanceForRelievingStaff(?, ?, ?, ?)',
                [staffId, relieveYear, relieveMonth, relieveDay]);
              console.log(`Auto-initialized attendance for relieving staff ${staffId}: days ${relieveDay + 1}-${daysInMonth} marked absent`);
            }
          }
        } catch (dateErr) {
          console.error('Auto-init relieving attendance error (non-critical):', dateErr);
        }
      }

      // Auto-initialize attendance for rejoining staff (inactive -> active, DOJ set mid-month)
      if (wasInactive && isActive === 1 && staff.DOJ) {
        try {
          const dojDate = new Date(staff.DOJ);
          const joinDay = dojDate.getDate();
          const joinMonth = dojDate.getMonth() + 1;
          const joinYear = dojDate.getFullYear();

          const [staffResult] = await db.promise().query(
            'SELECT SId FROM staff WHERE Code = ?', [code]
          );
          const staffId = staffResult[0]?.SId;

          if (staffId && joinDay > 1) {
            await db.promise().query('CALL sp_InitAttendanceForNewStaff(?, ?, ?, ?)',
              [staffId, joinYear, joinMonth, joinDay]);
            console.log(`Auto-initialized attendance for rejoining staff ${staffId}: days 1-${joinDay - 1} marked absent`);
          }
        } catch (dateErr) {
          console.error('Auto-init rejoin attendance error (non-critical):', dateErr);
        }
      }

      res.json({ message: "Staff updated successfully" });
    } else {
      const errorMap = {
        '-1': 'Invalid date sequence: Start date must be after previous termination',
        '-2': 'Termination date cannot be before start date'
      };
      res.status(400).json({
        error: errorMap[pSuccess] || 'Update failed'
      });
    }
  } catch (err) {
    console.error("Update error:", err);
    res.status(500).json({ error: "Database error" });
  }
});

// GET /api/attendance?date=YYYY-MM-DD&deptId=#
const MONTH_COLS = {
  1:  'Jan',  2: 'Feb',  3: 'Mar',  4: 'Apr',
  5:  'May',  6: 'Jun',  7: 'Jul',  8: 'Aug',
  9:  'Sep', 10: 'Oct', 11: 'Nov', 12: 'Dec'
};

const parseYmdDate = (dateString) => {
  if (!dateString || typeof dateString !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(dateString)) {
    return null;
  }
  const [year, month, day] = dateString.split('-').map(Number);
  if (month < 1 || month > 12) return null;
  const daysInMonth = new Date(year, month, 0).getDate();
  if (day < 1 || day > daysInMonth) return null;
  return { year, month, day };
};

// 3) GET /api/attendance?date=YYYY-MM-DD&deptId&activeFilter&search
app.get('/api/attendance', (req, res) => {
  const date = req.query.date;
  const deptId = req.query.deptId;
  const activeFilter = req.query.activeFilter || 'active';
  const search = req.query.search || '';

  if (!date) {
    return res.status(400).json({ error: 'date is required' });
  }
  const parsedDate = parseYmdDate(date);
  if (!parsedDate) return res.status(400).json({ error: 'Invalid date. Use YYYY-MM-DD.' });

  const { year, month, day } = parsedDate;
  const dayColumn = `d${day}`;

  let sql = `
    SELECT
      s.SId AS SID,
      s.Code AS CODE,
      s.FirstName AS FIRSTNAME,
      s.LastName AS SURNAME,
      s.StaffType AS StaffType,
      s.IsActive AS IsActive,
      d.DeptName AS DEPARTMENT,
      COALESCE(sma.\`${dayColumn}\` + 0, 0) AS is_present
    FROM staff s
    JOIN department d ON s.DeptId = d.ID
    LEFT JOIN staff_monthly_attendance sma
      ON s.SId = sma.staffid
      AND sma.year = ?
      AND sma.month = ?
    WHERE 1=1
  `;

  const params = [year, month];
  if (activeFilter === 'active') {
    sql += ' AND s.IsActive = 1';
  } else if (activeFilter === 'inactive') {
    sql += ' AND s.IsActive = 0';
  }

  if (deptId) {
    sql += ' AND s.DeptId = ?';
    params.push(deptId);
  }

  if (search) {
    sql += ' AND (s.FirstName LIKE ? OR s.LastName LIKE ? OR s.Code LIKE ?)';
    const searchPattern = `%${search}%`;
    params.push(searchPattern, searchPattern, searchPattern);
  }

  sql += ' ORDER BY s.DeptId, s.Code';

  db.query(sql, params, (err, rows) => {
    if (err) {
      console.error('GET /api/attendance error:', err);
      return res.status(500).json({ error: 'Server error' });
    }

    const result = rows.map((s) => {
      const dayVal = Number(s.is_present);
      return {
        SID: s.SID,
        CODE: s.CODE,
        FIRSTNAME: s.FIRSTNAME,
        SURNAME: s.SURNAME,
        StaffType: s.StaffType,
        IsActive: s.IsActive,
        DEPARTMENT: s.DEPARTMENT,
        attendance: dayVal === 1,
        Year: year
      };
    });

    res.json(result);
  });
});

// POST /api/attendance/apply-ot
// Marks this date as an OT day for every active employee present on that date.
app.post('/api/attendance/apply-ot', (req, res) => {
  const { date } = req.body;
  if (!date) return res.status(400).json({ error: 'date is required' });
  const parsedDate = parseYmdDate(date);
  if (!parsedDate) return res.status(400).json({ error: 'Invalid date. Use YYYY-MM-DD.' });
  const { year, month, day } = parsedDate;
  const col = `d${day}`;

  db.getConnection((connErr, connection) => {
    if (connErr) {
      console.error('[apply-ot] getConnection error:', connErr);
      return res.status(500).json({ error: 'DB connection failed' });
    }

    connection.beginTransaction((txErr) => {
      if (txErr) {
        console.error('[apply-ot] beginTransaction error:', txErr);
        connection.release();
        return res.status(500).json({ error: 'Transaction failed' });
      }

      connection.query(
        `SELECT s.SId AS staffid
         FROM staff s
         INNER JOIN staff_monthly_attendance m
           ON m.staffid = s.SId AND m.year = ? AND m.month = ?
         WHERE s.IsActive = 1
           AND COALESCE(m.\`${col}\` + 0, 1) = 0`,
        [year, month],
        (selErr, presentRows) => {
          if (selErr) {
            console.error('[apply-ot] SELECT present error:', selErr);
            return connection.rollback(() => {
              connection.release();
              res.status(500).json({ error: selErr.message });
            });
          }

          if (presentRows.length === 0) {
            return connection.commit(() => {
              connection.release();
              res.json({ success: true, marked: 0, message: 'No present employees found for this date' });
            });
          }

          connection.query(
            'SELECT staffid, ot, ot_days FROM staff_ot_bonus WHERE year = ? AND month = ?',
            [year, month],
            (bErr, bonusRows) => {
              if (bErr) {
                console.error('[apply-ot] SELECT bonus error:', bErr);
                return connection.rollback(() => {
                  connection.release();
                  res.status(500).json({ error: bErr.message });
                });
              }

              const byStaff = new Map();
              for (const row of bonusRows) {
                if (!byStaff.has(row.staffid)) byStaff.set(row.staffid, []);
                byStaff.get(row.staffid).push(row);
              }

              let insertCount = 0;
              let updateCount = 0;
              let noopCount = 0;
              const ops = [];

              for (const present of presentRows) {
                const staffId = present.staffid;
                const existing = byStaff.get(staffId);

                if (!existing || existing.length === 0) {
                  ops.push({ type: 'insert', staffId });
                  insertCount++;
                  continue;
                }

                const daySet = new Set();
                existing.forEach((row) => {
                  (row.ot_days || '').split(',').forEach((value) => {
                    const parsed = parseInt(value, 10);
                    if (!isNaN(parsed) && parsed >= 1 && parsed <= 31) daySet.add(parsed);
                  });
                });

                if (daySet.has(day)) {
                  noopCount++;
                } else {
                  daySet.add(day);
                  const days = [...daySet].sort((a, b) => a - b);
                  ops.push({ type: 'update', staffId, days: days.join(','), ot: days.length });
                  updateCount++;
                }
              }

              const queries = ops.map((op) => new Promise((resolve, reject) => {
                if (op.type === 'insert') {
                  connection.query(
                    'INSERT INTO staff_ot_bonus (staffid, year, month, ot, ot_days) VALUES (?, ?, ?, 1, ?)',
                    [op.staffId, year, month, String(day)],
                    (err) => err ? reject(err) : resolve()
                  );
                } else {
                  connection.query(
                    'UPDATE staff_ot_bonus SET ot = ?, ot_days = ? WHERE staffid = ? AND year = ? AND month = ?',
                    [op.ot, op.days, op.staffId, year, month],
                    (err) => err ? reject(err) : resolve()
                  );
                }
              }));

              Promise.all(queries)
                .then(() => {
                  connection.commit((commitErr) => {
                    if (commitErr) {
                      console.error('[apply-ot] COMMIT error:', commitErr);
                      return connection.rollback(() => {
                        connection.release();
                        res.status(500).json({ error: 'Commit failed', details: commitErr.message });
                      });
                    }
                    connection.release();
                    res.json({ success: true, marked: presentRows.length, inserted: insertCount, updated: updateCount, noop: noopCount });
                  });
                })
                .catch((err) => {
                  console.error('[apply-ot] EXECUTE error:', err);
                  connection.rollback(() => {
                    connection.release();
                    res.status(500).json({ error: err.message, sqlState: err.sqlState, code: err.code });
                  });
                });
            }
          );
        }
      );
    });
  });
});

// POST /api/attendance/remove-ot
// Removes this date from every employee's OT day list for the month.
app.post('/api/attendance/remove-ot', (req, res) => {
  const { date } = req.body;
  if (!date) return res.status(400).json({ error: 'date is required' });
  const parsedDate = parseYmdDate(date);
  if (!parsedDate) return res.status(400).json({ error: 'Invalid date. Use YYYY-MM-DD.' });
  const { year, month, day } = parsedDate;

  db.getConnection((connErr, connection) => {
    if (connErr) return res.status(500).json({ error: 'DB connection failed' });
    const conn = connection.promise();

    (async () => {
      try {
        await conn.beginTransaction();
        const [rows] = await conn.query(
          'SELECT staffid, ot, ot_days FROM staff_ot_bonus WHERE year = ? AND month = ?',
          [year, month]
        );

        const affected = rows.filter((row) => {
          const days = row.ot_days ? row.ot_days.split(',').map(Number) : [];
          return days.includes(day);
        });

        if (affected.length === 0) {
          await conn.commit();
          connection.release();
          return res.json({ success: true, removed: 0 });
        }

        for (const row of affected) {
          const newDays = (row.ot_days || '')
            .split(',')
            .map((value) => parseInt(value, 10))
            .filter((value) => !isNaN(value) && value !== day);
          await conn.query(
            'UPDATE staff_ot_bonus SET ot = ?, ot_days = ? WHERE staffid = ? AND year = ? AND month = ?',
            [newDays.length, newDays.join(','), row.staffid, year, month]
          );
        }

        await conn.commit();
        connection.release();
        return res.json({ success: true, removed: affected.length });
      } catch (err) {
        try {
          await conn.rollback();
        } catch (_) {
          // Ignore rollback errors so the original error can be returned.
        }
        connection.release();
        if (!res.headersSent) return res.status(500).json({ error: err.message || 'Server error' });
      }
    })();
  });
});

// POST /api/attendance/init-new-staff
app.post('/api/attendance/init-new-staff', (req, res) => {
  const { staffId, year, month, joinDay } = req.body;

  if (!staffId || !year || !month || !joinDay) {
    return res.status(400).json({ error: 'staffId, year, month, and joinDay are required' });
  }

  db.query(
    'CALL sp_InitAttendanceForNewStaff(?, ?, ?, ?)',
    [staffId, year, month, joinDay],
    (err) => {
      if (err) {
        console.error('Init new staff attendance error:', err);
        return res.status(500).json({ error: 'Failed to initialize attendance for new staff' });
      }
      res.json({ success: true, message: `Attendance initialized: days 1-${joinDay - 1} marked as absent` });
    }
  );
});

// POST /api/attendance/init-relieving-staff
app.post('/api/attendance/init-relieving-staff', (req, res) => {
  const { staffId, year, month, relieveDay } = req.body;

  if (!staffId || !year || !month || !relieveDay) {
    return res.status(400).json({ error: 'staffId, year, month, and relieveDay are required' });
  }

  db.query(
    'CALL sp_InitAttendanceForRelievingStaff(?, ?, ?, ?)',
    [staffId, year, month, relieveDay],
    (err) => {
      if (err) {
        console.error('Init relieving staff attendance error:', err);
        return res.status(500).json({ error: 'Failed to initialize attendance for relieving staff' });
      }
      res.json({ success: true, message: `Attendance initialized: days ${relieveDay + 1}-end marked as absent` });
    }
  );
});

// POST /api/attendance
// Plain attendance save: status 0=present, 1=absent. OT is managed through apply/remove OT endpoints.
app.post('/api/attendance', (req, res) => {
  const records = req.body.records;
  if (!Array.isArray(records) || records.length === 0) {
    return res.status(400).json({ error: 'records must be a non-empty array' });
  }

  const theDate = records[0]?.date;
  if (!theDate) {
    return res.status(400).json({ error: 'Invalid date' });
  }
  const parsedDate = parseYmdDate(theDate);
  if (!parsedDate) return res.status(400).json({ error: 'Invalid date. Use YYYY-MM-DD.' });

  const { year, month, day } = parsedDate;
  const dayColumn = `d${day}`;

  db.getConnection((connErr, connection) => {
    if (connErr) {
      console.error('Connection error:', connErr);
      return res.status(500).json({ error: 'Database connection failed' });
    }

    connection.beginTransaction((transErr) => {
      if (transErr) {
        console.error('Transaction begin error:', transErr);
        connection.release();
        return res.status(500).json({ error: 'Failed to begin transaction' });
      }

      const updateQueries = records.map((r) => {
        const staffId = r.staffId;
        const statusBit = r.status ? 1 : 0;

        return new Promise((resolve, reject) => {
          connection.query(
            `INSERT INTO staff_monthly_attendance (staffid, year, month, \`${dayColumn}\`)
             VALUES (?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE \`${dayColumn}\` = VALUES(\`${dayColumn}\`)`,
            [staffId, year, month, statusBit],
            (err, result) => err ? reject(err) : resolve(result)
          );
        });
      });

      Promise.all(updateQueries)
        .then(() => {
          connection.commit((commitErr) => {
            if (commitErr) {
              console.error('Commit error:', commitErr);
              return connection.rollback(() => {
                connection.release();
                res.status(500).json({ error: 'Transaction commit failed' });
              });
            }

            connection.release();
            res.json({ success: true, updated: records.length });
          });
        })
        .catch((queryErr) => {
          console.error('Attendance save failed, rolling back:', queryErr);
          connection.rollback(() => {
            connection.release();
            res.status(500).json({ error: 'Failed to save attendance', details: queryErr.message });
          });
        });
    });
  });
});

// GET /api/ot-days?year=X&month=Y
app.get('/api/ot-days', (req, res) => {
  const year = parseInt(req.query.year);
  const month = parseInt(req.query.month);
  if (!year || !month) return res.status(400).json({ error: 'year and month required' });

  db.query(
    `SELECT ot_days FROM staff_ot_bonus WHERE year = ? AND month = ? AND ot_days IS NOT NULL AND ot_days <> ''`,
    [year, month],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      const days = new Set();
      rows.forEach((row) => {
        row.ot_days.split(',').forEach((value) => {
          const day = parseInt(value, 10);
          if (!isNaN(day) && day >= 1 && day <= 31) days.add(day);
        });
      });
      res.json({ year, month, days: [...days].sort((a, b) => a - b) });
    }
  );
});

// GET /api/ot-bonus
app.get('/api/ot-bonus', (req, res) => {
  let year = parseInt(req.query.year);
  let month = parseInt(req.query.month);
  let deptId = req.query.deptId || 0;
  const secretKey = req.query.secretKey || req.headers['x-secret-key'];

  if (!secretKey) {
    return res.status(400).json({ error: 'Secret key is required' });
  }

  if (!year || !month) {
    const now = new Date();
    year = now.getFullYear();
    month = now.getMonth() + 1;
  }

  const sql = 'CALL sp_GetOTBonus(?, ?, ?, ?)';
  const params = [year, month, deptId, secretKey];

  db.query(sql, params, (err, results) => {
    if (err) {
      console.error('GET /api/ot-bonus error:', err);
      return res.status(500).json({ error: 'Server error' });
    }

    res.json(results[0]);
  });
});

// POST /api/ot-bonus
app.post('/api/ot-bonus', (req, res) => {
  const records = req.body.records;
  const secretKey = req.body.secretKey || req.headers['x-secret-key'];

  if (!secretKey) {
    return res.status(400).json({ error: 'Secret key is required' });
  }

  if (!Array.isArray(records) || records.length === 0) {
    return res.status(400).json({ error: 'records must be a non-empty array' });
  }

  const year = records[0]?.year;
  const month = records[0]?.month;

  db.getConnection((connErr, connection) => {
    if (connErr) {
      console.error('Connection error:', connErr);
      return res.status(500).json({ error: 'Database connection failed' });
    }

    connection.beginTransaction((transErr) => {
      if (transErr) {
        console.error('Transaction begin error:', transErr);
        connection.release();
        return res.status(500).json({ error: 'Failed to begin transaction' });
      }

      const updateQueries = records.map((r) => {
        const staffId = r.staffId;
        const bonus = r.bonus || 0;

        return new Promise((resolve, reject) => {
          const sql = 'CALL sp_UpdateOTBonus(?, ?, ?, ?, ?)';
          const values = [staffId, year, month, bonus, secretKey];

          connection.query(sql, values, (err, result) => {
            if (err) {
              console.error('Update/Insert error for staffId', staffId, ':', err);
              return reject(err);
            }
            resolve(result);
          });
        });
      });

      Promise.all(updateQueries)
        .then(() => {
          connection.commit((commitErr) => {
            if (commitErr) {
              console.error('Commit error:', commitErr);
              return connection.rollback(() => {
                connection.release();
                res.status(500).json({ error: 'Transaction commit failed' });
              });
            }

            connection.release();
            res.json({ success: true, updated: records.length });
          });
        })
        .catch((queryErr) => {
          console.error('Query failed, rolling back:', queryErr);
          connection.rollback(() => {
            connection.release();
            res.status(500).json({ error: 'Failed to update bonus records', details: queryErr.message });
          });
        });
    });
  });
});

app.get('/api/get-deptname', (req, res) => {
  const query = `
    SELECT ID, DeptName FROM department
  `;
  db.query(query, (err, results) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json(results);
  });
});

// =====================================================
// Admin Monthly Attendance
// =====================================================

// GET /api/attendance/monthly — fetch all day columns for a month
app.get('/api/attendance/monthly', (req, res) => {
  const { year, month, deptId, activeFilter, search } = req.query;

  if (!year || !month) {
    return res.status(400).json({ error: 'year and month are required' });
  }

  const daysInMonth = new Date(parseInt(year), parseInt(month), 0).getDate();
  // Default to 0 (present) if no attendance record exists
  const dayColumns = Array.from({ length: daysInMonth }, (_, i) => `COALESCE(sma.d${i + 1} + 0, 0) AS d${i + 1}`).join(', ');

  let sql = `
    SELECT
      s.SId AS SID,
      s.Code AS CODE,
      s.FirstName AS FIRSTNAME,
      s.LastName AS SURNAME,
      s.StaffType AS StaffType,
      s.IsActive AS IsActive,
      d.DeptName AS DEPARTMENT,
      s.DeptId AS DeptId,
      ${dayColumns}
    FROM staff s
    JOIN department d ON s.DeptId = d.ID
    LEFT JOIN staff_monthly_attendance sma
      ON s.SId = sma.staffid
      AND sma.year = ?
      AND sma.month = ?
    WHERE 1=1
  `;

  const params = [parseInt(year), parseInt(month)];

  // Active/Inactive filter
  const af = activeFilter || 'active';
  if (af === 'active') {
    sql += ' AND s.IsActive = 1';
  } else if (af === 'inactive') {
    sql += ' AND s.IsActive = 0';
  }

  if (deptId) {
    sql += ' AND s.DeptId = ?';
    params.push(parseInt(deptId));
  }

  if (search) {
    sql += ' AND (s.FirstName LIKE ? OR s.LastName LIKE ? OR s.Code LIKE ?)';
    const sp = `%${search}%`;
    params.push(sp, sp, sp);
  }

  sql += ' ORDER BY s.DeptId, s.Code';

  db.query(sql, params, (err, rows) => {
    if (err) {
      console.error('GET /api/attendance/monthly error:', err);
      return res.status(500).json({ error: 'Server error' });
    }

    const result = rows.map((s) => {
      const days = {};
      for (let i = 1; i <= daysInMonth; i++) {
        // 0 = present, 1 = absent in DB
        days[`d${i}`] = s[`d${i}`];
      }
      return {
        SID: s.SID,
        CODE: s.CODE,
        FIRSTNAME: s.FIRSTNAME,
        SURNAME: s.SURNAME,
        StaffType: s.StaffType,
        IsActive: s.IsActive,
        DEPARTMENT: s.DEPARTMENT,
        DeptId: s.DeptId,
        ...days
      };
    });

    res.json({ data: result, daysInMonth });
  });
});

// PUT /api/attendance/monthly — bulk update monthly attendance
app.put('/api/attendance/monthly', (req, res) => {
  const { year, month, changes } = req.body;
  // changes: [{ staffId, day, value }]  value: 0=present, 1=absent

  if (!year || !month || !Array.isArray(changes) || changes.length === 0) {
    return res.status(400).json({ error: 'year, month, and changes array are required' });
  }

  // Validate all day values are numbers between 1 and 31
  for (const c of changes) {
    const day = parseInt(c.day);
    if (isNaN(day) || day < 1 || day > 31) {
      return res.status(400).json({ error: `Invalid day value: ${c.day}` });
    }
    c.day = day; // Ensure it's an integer
    c.value = parseInt(c.value) === 1 ? 1 : 0; // Sanitize to 0 or 1
  }

  db.getConnection((connErr, connection) => {
    if (connErr) {
      console.error('Connection error:', connErr);
      return res.status(500).json({ error: 'Database connection failed' });
    }

    connection.beginTransaction((transErr) => {
      if (transErr) {
        console.error('Transaction begin error:', transErr);
        connection.release();
        return res.status(500).json({ error: 'Failed to begin transaction' });
      }

      const queries = changes.map((c) => {
        const dayColumn = `d${c.day}`;
        const sql = `
          INSERT INTO staff_monthly_attendance (staffid, year, month, ${dayColumn})
          VALUES (?, ?, ?, ?)
          ON DUPLICATE KEY UPDATE ${dayColumn} = ?
        `;
        return new Promise((resolve, reject) => {
          connection.query(sql, [c.staffId, parseInt(year), parseInt(month), c.value, c.value], (err) => {
            if (err) return reject(err);
            resolve();
          });
        });
      });

      Promise.all(queries)
        .then(() => {
          connection.commit((commitErr) => {
            if (commitErr) {
              return connection.rollback(() => {
                connection.release();
                res.status(500).json({ error: 'Transaction commit failed' });
              });
            }
            connection.release();
            res.json({ success: true, message: `${changes.length} attendance records updated` });
          });
        })
        .catch((err) => {
          console.error('Monthly attendance update error:', err);
          connection.rollback(() => {
            connection.release();
            res.status(500).json({ error: 'Failed to update attendance' });
          });
        });
    });
  });
});

app.post('/api/verify-secret', (req, res) => {
  const { secretKey } = req.body;
  db.query("CALL sp_GetEnc(?)", [secretKey], (err, result) => {
    if (err)
      {
        console.log(err);
        return res.status(500).send(err);
      }
    res.json(result[0][0].SuperKey);
    //console.log(result[0][0].SuperKey);
});
});


// =====================================================================
// JMS / TSS API  -  71 new routes ported from the dev branch.
// Purely additive: no path here collides with any pre-existing prod route.
// =====================================================================

// =====================================================
// JMS (Job Management System) API Endpoints
// =====================================================

// ----- CLIENTS -----
// Get all clients
app.get('/api/jms/clients', verifyToken, (req, res) => {
  db.query("CALL SP_GetClients()", (err, results) => {
    if (err) {
      console.error('Error fetching clients:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// ----- JOB TYPES -----
// Get all job types
app.get('/api/jms/job-types', verifyToken, (req, res) => {
  db.query("CALL SP_GetJob_Types()", (err, results) => {
    if (err) {
      console.error('Error fetching job types:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// ----- JOB CLASSIFICATIONS -----
// Get all job classifications
app.get('/api/jms/classifications', verifyToken, (req, res) => {
  db.query("CALL SP_GetClassifications()", (err, results) => {
    if (err) {
      console.error('Error fetching classifications:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// ----- JOB STATUS -----
// Get all job statuses
app.get('/api/jms/job-status', verifyToken, (req, res) => {
  db.query("CALL SP_GetJobStatusType()", (err, results) => {
    if (err) {
      console.error('Error fetching job status:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    const statuses = results[0] || [];
    res.json(statuses);
  });
});

// Returns ALL job numbers for a specific client, ordered by job number.
// The Update Job dropdown virtualizes rendering, so returning the full list (even ~5000) is safe.
app.get('/api/jms/client-jobs', verifyToken, (req, res) => {
  const { clientId } = req.query;
  if (!clientId) return res.json([]);
  db.query(
    'SELECT TSS_Job_No FROM jobs WHERE Client_ID = ? ORDER BY TSS_Job_No',
    [clientId],
    (err, results) => {
      if (err) return dbError(res, err, 'GET /api/jms/client-jobs');
      res.json(results);
    },
  );
});

// ----- IC TYPES / LOCATION TYPES -----
// Get all IC/location types
app.get('/api/jms/ic-types', verifyToken, (req, res) => {
  db.query("CALL SP_GetLocationType()", (err, results) => {
    if (err) {
      console.error('Error fetching IC types:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// =====================================================================
// Reference data maintenance - clients, job types, location (IC) types
// =====================================================================
// Backs the three "Manage Jobs" admin screens. Restricted to admin and
// htpl_admin (Job Admin).
//
// ADD and UPDATE only, by design - see reference_data_procedures.sql. The
// schema has nothing stopping a referenced row from being deleted, so a
// delete endpoint would silently orphan live jobs.
//
// The procedures these call must be applied to each database first:
//   mysql -u <user> -p <db> < backend/reference_data_procedures.sql

const trimmed = (value) => (typeof value === 'string' ? value.trim() : '');

// ----- CLIENTS -----
app.post('/api/jms/clients', verifyToken, requireRole(...ROLES_MANAGE_REFDATA), (req, res) => {
  const { clientName, contactPerson, email, contactNo, address, city, state, postal, country } = req.body;
  if (!trimmed(clientName)) return res.status(400).json({ error: 'Client name is required' });

  db.query(
    "CALL SP_AddClient(?, ?, ?, ?, ?, ?, ?, ?, ?)",
    [
      trimmed(clientName), trimmed(contactPerson), trimmed(email),
      Number(contactNo) || 0, trimmed(address), trimmed(city),
      trimmed(state), Number(postal) || 0, trimmed(country),
    ],
    (err, results) => {
      if (err) return refDataError(res, err, 'POST /api/jms/clients');
      res.status(201).json({ success: true, client: (results[0] || [])[0] || null });
    }
  );
});

app.put('/api/jms/clients/:clientId', verifyToken, requireRole(...ROLES_MANAGE_REFDATA), (req, res) => {
  const { clientId } = req.params;
  const { clientName, contactPerson, email, contactNo, address, city, state, postal, country } = req.body;
  if (!trimmed(clientName)) return res.status(400).json({ error: 'Client name is required' });

  db.query(
    "CALL SP_UpdateClient(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    [
      Number(clientId), trimmed(clientName), trimmed(contactPerson), trimmed(email),
      Number(contactNo) || 0, trimmed(address), trimmed(city),
      trimmed(state), Number(postal) || 0, trimmed(country),
    ],
    (err) => {
      if (err) return refDataError(res, err, 'PUT /api/jms/clients/:clientId');
      res.json({ success: true });
    }
  );
});

// ----- JOB TYPES -----
app.post('/api/jms/job-types', verifyToken, requireRole(...ROLES_MANAGE_REFDATA), (req, res) => {
  const { jobType, jobDesc } = req.body;
  if (!trimmed(jobType)) return res.status(400).json({ error: 'Job type is required' });

  db.query("CALL SP_AddJobType(?, ?)", [trimmed(jobType), trimmed(jobDesc)], (err, results) => {
    if (err) return refDataError(res, err, 'POST /api/jms/job-types');
    res.status(201).json({ success: true, jobType: (results[0] || [])[0] || null });
  });
});

// Renaming retags every job holding the old text - jobs.Job_Type stores the
// label, not the id. JobsRetagged is returned so the UI can report it.
app.put('/api/jms/job-types/:jobTypeId', verifyToken, requireRole(...ROLES_MANAGE_REFDATA), (req, res) => {
  const { jobTypeId } = req.params;
  const { jobType, jobDesc } = req.body;
  if (!trimmed(jobType)) return res.status(400).json({ error: 'Job type is required' });

  db.query(
    "CALL SP_UpdateJobType(?, ?, ?)",
    [Number(jobTypeId), trimmed(jobType), trimmed(jobDesc)],
    (err, results) => {
      if (err) return refDataError(res, err, 'PUT /api/jms/job-types/:jobTypeId');
      res.json({ success: true, jobsRetagged: (results[0] || [])[0]?.JobsRetagged ?? 0 });
    }
  );
});

// ----- LOCATION (IC) TYPES -----
app.post('/api/jms/ic-types', verifyToken, requireRole(...ROLES_MANAGE_REFDATA), (req, res) => {
  const { icType } = req.body;
  if (!trimmed(icType)) return res.status(400).json({ error: 'Location type is required' });

  db.query("CALL SP_AddLocationType(?)", [trimmed(icType)], (err, results) => {
    if (err) return refDataError(res, err, 'POST /api/jms/ic-types');
    res.status(201).json({ success: true, icType: (results[0] || [])[0] || null });
  });
});

// Same cascade as job types, against locations.IC_Type.
app.put('/api/jms/ic-types/:icTypeId', verifyToken, requireRole(...ROLES_MANAGE_REFDATA), (req, res) => {
  const { icTypeId } = req.params;
  const { icType } = req.body;
  if (!trimmed(icType)) return res.status(400).json({ error: 'Location type is required' });

  db.query(
    "CALL SP_UpdateLocationType(?, ?)",
    [Number(icTypeId), trimmed(icType)],
    (err, results) => {
      if (err) return refDataError(res, err, 'PUT /api/jms/ic-types/:icTypeId');
      res.json({ success: true, locationsRetagged: (results[0] || [])[0]?.LocationsRetagged ?? 0 });
    }
  );
});

// ----- JOBS -----
// Get jobs list with filters
app.get('/api/jms/jobs', verifyToken, (req, res) => {
  let { clientId, month, year } = req.query;
  
  // Ensure we have primitive values, not objects
  // Handle case where frontend sends object as string like "[object Object]" or serialized JSON
  if (typeof clientId === 'object' || (typeof clientId === 'string' && clientId.includes('{'))) {
    try {
      const parsed = typeof clientId === 'string' ? JSON.parse(clientId) : clientId;
      clientId = parsed.value || '0';
    } catch { clientId = '0'; }
  }
  if (typeof month === 'object' || (typeof month === 'string' && month.includes('{'))) {
    try {
      const parsed = typeof month === 'string' ? JSON.parse(month) : month;
      month = parsed.value || 0;
    } catch { month = 0; }
  }
  if (typeof year === 'object' || (typeof year === 'string' && year.includes('{'))) {
    try {
      const parsed = typeof year === 'string' ? JSON.parse(year) : year;
      year = parsed.value || new Date().getFullYear();
    } catch { year = new Date().getFullYear(); }
  }
  
  let pClientId = String(clientId || '0');
  // Enforce client isolation: a client user may only read their own clientIds.
  if (req.userRole === 'client') {
    const scoped = scopeClientId(req, pClientId);
    if (scoped === null) return res.status(403).json({ error: 'Forbidden: client not allowed for this clientId' });
    pClientId = scoped;
  }
  const parsedMonth = Number.parseInt(month, 10);
  const parsedYear = Number.parseInt(year, 10);
  const pMonth = Number.isNaN(parsedMonth) ? 0 : parsedMonth;
  const pYear = Number.isNaN(parsedYear) ? new Date().getFullYear() : parsedYear;

  db.query("CALL SP_GetJobs(?, ?, ?)", [pClientId, pMonth, pYear], (err, results) => {
    if (err) {
      console.error('Error fetching jobs:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    const jobs = results[0] || [];
    
    // Merge priority info from job_priority table
    if (jobs.length === 0) return res.json(jobs);
    
    const jobNos = jobs.map(j => j.TSS_Job_No || j.tss_job_no).filter(Boolean);
    if (jobNos.length === 0) return res.json(jobs);
    
    db.query(
      "CALL sp_GetJobPrioritiesByCsv(?)",
      [jobNos.join(',')],
      (err2, priorityCall) => {
        if (err2) {
          // If job_priority lookup fails, return jobs without priority info
          console.error('Error fetching priority info for jobs:', err2.message);
          return res.json(jobs);
        }
        const priorityResults = priorityCall[0] || [];
        // Build a map of jobNo -> priority
        const priorityMap = {};
        (priorityResults || []).forEach(p => {
          priorityMap[p.TSS_Job_No] = p.Priority;
        });
        // Merge priority into jobs
        const mergedJobs = jobs.map(job => ({
          ...job,
          priority: priorityMap[job.TSS_Job_No || job.tss_job_no] || 0
        }));
        res.json(mergedJobs);
      }
    );
  });
});

// Validate if job number exists
app.get('/api/jms/jobs/validate/:jobNo', verifyToken, (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_ValidateJob(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error validating job:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    const count = results[0][0]['count(*)'] || results[0][0].tss_job_no;
    res.json({ exists: count > 0 });
  });
});

// Get single job details
app.get('/api/jms/jobs/:jobNo', verifyToken, (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_GetJobinfo(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error fetching job info:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }

    // mysql2 parses DATETIME into a JS Date using the server's local TZ; res.json would then
    // serialize it to a UTC ISO string and shift the wall-clock (e.g. 10:00 -> 17:00 on a UTC-7
    // server). Re-emit the literal stored wall-clock using local getters, which reverse mysql2's
    // local parse — so the time is correct regardless of the server's timezone.
    const toWallClock = (v) => {
      if (!(v instanceof Date)) return v;
      const p = (n) => String(n).padStart(2, '0');
      return `${v.getFullYear()}-${p(v.getMonth() + 1)}-${p(v.getDate())} ` +
             `${p(v.getHours())}:${p(v.getMinutes())}:${p(v.getSeconds())}`;
    };
    const surveyDates = (results[1] || []).map((s) => {
      const start = toWallClock(s.Survey_Start_Time ?? s.survey_start_time);
      const end = toWallClock(s.Survey_End_Time ?? s.survey_end_time);
      return {
        ...s,
        Survey_Start_Time: start,
        survey_start_time: start,
        Survey_End_Time: end,
        survey_end_time: end,
      };
    });

    // SP_GetJobinfo returns: job info, survey dates, locations
    res.json({
      job: results[0] ? results[0][0] : null,
      surveyDates,
      locations: results[2] || []
    });
  });
});


// Add new job (requires JOBS_ADD permission: admin, htpl_admin, htpl_user, staff_admin)
app.post('/api/jms/jobs', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { 
    tssJobNo, clientId, jobName, jobType, totalLocations, 
    classification, expectedDeliveryDate, createdBy 
  } = req.body;

  if (!tssJobNo || !clientId) {
    return res.status(400).json({ error: 'Job number and client ID are required' });
  }

  const formattedDate = expectedDeliveryDate ? formatDateForMySQL(expectedDeliveryDate) : null;

  db.query(
    "CALL SP_AddJob(?, ?, ?, ?, ?, ?, ?, ?)",
    [tssJobNo, clientId, jobName, jobType, totalLocations || 0, classification, formattedDate, createdBy],
    (err, results) => {
      if (err) {
        console.error('Error adding job:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, message: 'Job added successfully', jobNo: tssJobNo });
    }
  );
});

// Update job (requires JOBS_UPDATE permission: admin, htpl_admin, htpl_user, staff_admin)
app.put('/api/jms/jobs/:jobNo', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { jobNo } = req.params;
  const { 
    clientId, jobName, jobType, totalLocations, classification, 
    expectedDeliveryDate, sentDate, updatedBy, status 
  } = req.body;

  const formattedExpectedDate = expectedDeliveryDate ? formatDateForMySQL(expectedDeliveryDate) : null;
  const formattedSentDate = sentDate ? formatDateForMySQL(sentDate) : null;

  db.query(
    "CALL SP_UpdateJob(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    [jobNo, clientId, jobName, jobType, totalLocations, classification, formattedExpectedDate, formattedSentDate, updatedBy, status],
    (err, results) => {
      if (err) {
        console.error('Error updating job:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, message: 'Job updated successfully' });
    }
  );
});

// Update client job number (TSS_Job_No) across all linked JMS tables
app.put('/api/jms/jobs/:jobNo/job-no', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { jobNo } = req.params;
  const { newJobNo } = req.body;

  const oldJobNo = String(jobNo || '').trim();
  const nextJobNo = String(newJobNo || '').trim();

  if (!oldJobNo || !nextJobNo) {
    return res.status(400).json({ error: 'Current and new job number are required' });
  }

  if (oldJobNo === nextJobNo) {
    return res.json({ success: true, message: 'Job number unchanged', jobNo: oldJobNo });
  }

  db.query("CALL sp_CheckJobNoExists(?)", [nextJobNo], (checkErr, checkCall) => {
    if (checkErr) return dbError(res, checkErr, 'PUT /api/jms/jobs/:jobNo/job-no (check)');

    const total = checkCall?.[0]?.[0]?.total || 0;
    if (total > 0) {
      return res.status(400).json({ error: 'Job number already exists' });
    }

    // sp_RenameJobNoCascade renames jobs, locations, job_survey_date,
    // job_location_multiplier and job_priority atomically in one transaction.
    db.query("CALL sp_RenameJobNoCascade(?, ?)", [oldJobNo, nextJobNo], (renameErr) => {
      if (renameErr) return dbError(res, renameErr, 'PUT /api/jms/jobs/:jobNo/job-no (rename)');
      res.json({ success: true, message: 'Client job number updated successfully', jobNo: nextJobNo });
    });
  });
});

// Update job status only
app.put('/api/jms/jobs/:jobNo/status', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user'), (req, res) => {
  const { jobNo } = req.params;
  const { status, updatedBy } = req.body;

  db.query(
    "CALL SP_UpdateJobStatus(?, ?, ?)",
    [jobNo, status, updatedBy],
    (err, results) => {
      if (err) {
        console.error('Error updating job status:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, message: 'Job status updated successfully' });
    }
  );
});

// Set/unset job priority (staff_admin: part of the Dashboard update access grant)
app.post('/api/jms/jobs/:jobNo/priority', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { jobNo } = req.params;
  const { clientId, jobName, jobType, totalLocations, priority } = req.body;

  db.query(
    "CALL SP_AddPriorityJob(?, ?, ?, ?, ?, ?)",
    [jobNo, clientId, jobName, jobType, totalLocations, priority || 0],
    (err, results) => {
      if (err) {
        console.error('Error setting job priority:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, message: priority ? 'Job marked as priority' : 'Priority removed from job' });
    }
  );
});

// Delete job
app.delete('/api/jms/jobs/:jobNo', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user'), (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_DeleteJobs(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error deleting job:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true, message: 'Job deleted successfully' });
  });
});

// ----- JOB SURVEY DATES -----
// Add job survey date
app.post('/api/jms/jobs/:jobNo/survey-dates', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { jobNo } = req.params;
  const { surveyStartTime, surveyEndTime, surveyPeriodNo } = req.body;

  db.query(
    "CALL SP_AddJob_Survey_Date(?, ?, ?, ?)",
    [jobNo, surveyStartTime, surveyEndTime, surveyPeriodNo || 1],
    (err, results) => {
      if (err) {
        console.error('Error adding survey date:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, message: 'Survey date added successfully' });
    }
  );
});

// Update job survey date
app.put('/api/jms/jobs/:jobNo/survey-dates', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { jobNo } = req.params;
  const { surveyStartTime, surveyEndTime, surveyPeriodNo, surveyDateId } = req.body;

  // With an id, update that exact row. Without one, fall back to the legacy upsert keyed on
  // period number, which clients built before migration/20 still send.
  // Never `return db.query(...)` from a handler: Express 5 treats the returned Query as a
  // promise, calls its .then (which mysql2 makes throw), and answers 500 before the query ends.
  if (surveyDateId) {
    db.query(
      "CALL SP_UpdateJob_Survey_DateById(?, ?, ?, ?, ?)",
      [jobNo, surveyDateId, surveyStartTime, surveyEndTime, surveyPeriodNo || 1],
      (err) => {
        if (err) return refDataError(res, err, 'PUT /api/jms/jobs/:jobNo/survey-dates');
        res.json({ success: true, message: 'Survey date updated successfully' });
      }
    );
    return;
  }

  db.query(
    "CALL SP_UpdateJob_Survey_Date(?, ?, ?, ?)",
    [jobNo, surveyStartTime, surveyEndTime, surveyPeriodNo || 1],
    (err, results) => {
      if (err) {
        console.error('Error updating survey date:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, message: 'Survey date updated successfully' });
    }
  );
});

// Delete one survey timing by its Job_Survey_Date_id (part of the update-job save flow, see
// UpdateJob.jsx). Refused with 409 if staff time sessions reference it.
app.delete('/api/jms/jobs/:jobNo/survey-dates/:surveyDateId', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { jobNo } = req.params;
  const surveyDateId = parseInt(req.params.surveyDateId, 10);
  if (!Number.isInteger(surveyDateId) || surveyDateId <= 0) {
    return res.status(400).json({ error: 'Invalid survey timing id' });
  }

  db.query(
    "CALL SP_DeleteJob_Survey_Date(?, ?)",
    [jobNo, surveyDateId],
    (err) => {
      if (err) return refDataError(res, err, 'DELETE /api/jms/jobs/:jobNo/survey-dates/:surveyDateId');
      res.json({ success: true, message: 'Survey date deleted successfully' });
    }
  );
});

// ----- LOCATIONS -----
// Add location to job
app.post('/api/jms/jobs/:jobNo/locations', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { jobNo } = req.params;
  const { locationId, locationName, icType, actualMultiplier } = req.body;

  db.query(
    "CALL SP_AddLocation(?, ?, ?, ?, ?)",
    [jobNo, locationId, locationName, icType, actualMultiplier || 0],
    (err, results) => {
      if (err) {
        console.error('Error adding location:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      const totalLocations = results[0] ? results[0][0]?.total_locations : 0;
      res.json({ success: true, message: 'Location added successfully', totalLocations });
    }
  );
});

// Delete location from job (part of the update-job save flow, see UpdateJob.jsx)
app.delete('/api/jms/jobs/:jobNo/locations/:locationId', verifyToken, requireRole('admin', 'htpl_admin', 'htpl_user', 'staff_admin'), (req, res) => {
  const { jobNo, locationId } = req.params;

  db.query(
    "CALL SP_DeleteLocation(?, ?)",
    [jobNo, locationId],
    (err, results) => {
      if (err) {
        console.error('Error deleting location:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      const totalLocations = results[0] ? results[0][0]?.total_locations : 0;
      res.json({ success: true, message: 'Location deleted successfully', totalLocations });
    }
  );
});

// ----- MULTIPLIERS -----
// Get multipliers for a job
app.get('/api/jms/jobs/:jobNo/multipliers', verifyToken, (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_GetMultiplier(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error fetching multipliers:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Update job location multiplier
app.put('/api/jms/jobs/:jobNo/multipliers', verifyToken, requireRole('admin', 'htpl_admin'), (req, res) => {
  const { jobNo } = req.params;
  const { locationId, actualMultiplier, surveyPeriodNo } = req.body;

  db.query(
    "CALL SP_UpdateJobLocMultiplier(?, ?, ?, ?)",
    [jobNo, locationId, actualMultiplier, surveyPeriodNo ?? 0],
    (err, results) => {
      if (err) {
        console.error('Error updating multiplier:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, message: 'Multiplier updated successfully' });
    }
  );
});

// ----- JOB COMMENTS -----
// Get comments for a job
app.get('/api/jms/jobs/:jobNo/comments', verifyToken, (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_GetCommentsByJob(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error fetching comments:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Get latest comments (for dashboard)
app.get('/api/jms/comments/latest', verifyToken, (req, res) => {
  db.query("CALL SP_GetLatestCommentsByJob()", (err, results) => {
    if (err) {
      console.error('Error fetching latest comments:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Alias route for comments (used by Dashboard)
app.get('/api/jms/comments/:jobNo', verifyToken, (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_GetCommentsByJob(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error fetching comments:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Add comment to job (POST /api/jms/comments used by Dashboard)
app.post('/api/jms/comments', verifyToken, (req, res) => {
  const { jobNo, username, comment } = req.body;

  if (!comment || !jobNo) {
    return res.status(400).json({ error: 'JobNo and Comment are required' });
  }

  // SP_AddCommenttoJob expects: (pUsername, pComment, pJobNo)
  // After adding, fetch updated comments
  db.query(
    "CALL SP_AddCommenttoJob(?, ?, ?)",
    [username || 'Admin', comment, jobNo],
    (err) => {
      if (err) {
        console.error('Error adding comment:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      // Return updated comments list (matching HTPL InsertMethod behavior)
      db.query("CALL SP_GetCommentsByJob(?)", [jobNo], (err2, results) => {
        if (err2) {
          return res.status(500).json({ error: 'Database error', details: err2.message });
        }
        res.json(results[0]);
      });
    }
  );
});

// Add comment to job
app.post('/api/jms/jobs/:jobNo/comments', verifyToken, (req, res) => {
  const { jobNo } = req.params;
  const { username, comment } = req.body;

  if (!comment) {
    return res.status(400).json({ error: 'Comment is required' });
  }

  // SP_AddCommenttoJob expects: (pUsername, pComment, pJobNo)
  db.query(
    "CALL SP_AddCommenttoJob(?, ?, ?)",
    [username || 'Admin', comment, jobNo],
    (err, results) => {
      if (err) {
        console.error('Error adding comment:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, message: 'Comment added successfully' });
    }
  );
});


// ----- HOLIDAYS -----
// Get all holidays
app.get('/api/jms/holidays', verifyToken, (req, res) => {
  db.query("CALL SP_GetHolidays()", (err, results) => {
    if (err) {
      console.error('Error fetching holidays:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Add holiday
app.post('/api/jms/holidays', verifyToken, requireRole('admin'), (req, res) => {
  const { hDate, holiday } = req.body;

  if (!hDate || !holiday) {
    return res.status(400).json({ error: 'Date and holiday name are required' });
  }

  const formattedDate = formatDateForMySQL(hDate);

  db.query(
    "CALL sp_InsertHolidayReturning(?, ?)",
    [formattedDate, holiday],
    (err, results) => {
      if (err) return dbError(res, err, 'POST /api/jms/holidays');
      const holidayId = results[0] ? results[0][0]?.holidayId : null;
      res.json({ success: true, message: 'Holiday added successfully', holidayId });
    }
  );
});

// Delete holiday
app.delete('/api/jms/holidays/:hId', verifyToken, requireRole('admin'), (req, res) => {
  const { hId } = req.params;

  db.query("CALL SP_DeleteHoliday(?)", [parseInt(hId)], (err, results) => {
    if (err) {
      console.error('Error deleting holiday:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true, message: 'Holiday deleted successfully' });
  });
});

// ----- JMS USERS -----
// Get all JMS users
app.get('/api/jms/users', verifyToken, requireRole('admin'), (req, res) => {
  db.query("CALL SP_GetUsers_JMS()", (err, results) => {
    if (err) {
      console.error('Error fetching JMS users:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Get non-admin JMS users
app.get('/api/jms/users/non-admin', verifyToken, requireRole('admin'), (req, res) => {
  db.query("CALL SP_getUsersNotAdmin()", (err, results) => {
    if (err) {
      console.error('Error fetching non-admin users:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Get user groups
app.get('/api/jms/user-groups', verifyToken, (req, res) => {
  const { excludeAdmin } = req.query;
  const groupVal = excludeAdmin === 'true' ? 1 : 0;

  db.query("CALL sp_GetUserGroupsJMS(?)", [groupVal], (callErr, callResults) => {
    if (!callErr) {
      return res.json((callResults && callResults[0]) || []);
    }

    // Backward-compatible fallback for older schemas using legacy SP/table names.
    console.warn('sp_GetUserGroupsJMS failed, falling back to sp_getusergroup:', callErr.message);
    db.query("CALL sp_getusergroup(?)", [groupVal], (err, results) => {
      if (err) return dbError(res, err, 'GET /api/jms/user-groups');
      res.json(results[0] || []);
    });
  });
});

// Check username availability
app.get('/api/jms/users/check/:username', verifyToken, requireRole('admin'), (req, res) => {
  const { username } = req.params;

  db.query("CALL SP_Check_UserName(?)", [username], (err, results) => {
    if (err) {
      console.error('Error checking username:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    const exists = results[0] && results[0].length > 0;
    res.json({ exists, user: exists ? results[0][0] : null });
  });
});

// Add new JMS user
app.post('/api/jms/users', verifyToken, requireRole('admin'), (req, res) => {
  const { username, password, userGroupId, clientGroup, createdBy, updatedBy } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  // Hash password with SHA1 to match HTPL system
  const crypto = require('crypto');
  const hashedPassword = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();

  db.query(
    "CALL sp_UpsertUserJMS(?, ?, ?, ?, ?, ?, 1)",
    [username, hashedPassword, userGroupId, clientGroup || null, createdBy, updatedBy],
    (err, results) => {
      if (err) return dbError(res, err, 'POST /api/jms/users');
      const retVal = results[0] ? results[0][0]?.result : null;
      if (retVal === -1) {
        return res.status(400).json({ error: 'Username already exists' });
      }
      // Fetch the newly created user's ID
      db.query("CALL sp_GetUserIdByUsernameJMS(?)", [username], (err2, userCall) => {
        const userResult = err2 ? [] : (userCall[0] || []);
        if (userResult.length === 0) {
          return res.json({ success: true, message: 'User added successfully' });
        }
        res.json({ success: true, message: 'User added successfully', userId: userResult[0].UserId });
      });
    }
  );
});

// Update JMS user
app.put('/api/jms/users/:username', verifyToken, requireRole('admin'), (req, res) => {
  const { username } = req.params;
  const { password, userGroupId, clientGroup, updatedBy } = req.body;

  // Hash password with SHA1 if provided, otherwise null (no password change)
  let hashedPassword = null;
  if (password) {
    const crypto = require('crypto');
    hashedPassword = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
  }

  db.query(
    "CALL sp_UpsertUserJMS(?, ?, ?, ?, ?, ?, 2)",
    [username, hashedPassword, userGroupId, clientGroup || null, null, updatedBy],
    (err) => {
      if (err) return dbError(res, err, 'PUT /api/jms/users/:username');
      res.json({ success: true, message: 'User updated successfully' });
    }
  );
});

// Delete JMS user
app.delete('/api/jms/users/:username', verifyToken, requireRole('admin'), (req, res) => {
  const { username } = req.params;

  db.query("CALL SP_DeleteUser(?)", [username], (err, results) => {
    if (err) {
      console.error('Error deleting JMS user:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true, message: 'User deleted successfully' });
  });
});

// JMS user login/validation
app.post('/api/jms/auth/login', loginRateLimit, (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  db.query("CALL SP_ValidateUser_JMS(?, ?)", [username, password], (err, results) => {
    if (err) {
      console.error('Error validating JMS user:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    
    if (results[0] && results[0].length > 0) {
      const user = results[0][0];
      // Generate JWT token
      const token = jwt.sign(
        { username, userGroupId: user.usergroupid, clientId: user.client_id },
        JWT_SECRET,
        { expiresIn: '24h' }
      );
      res.json({ 
        success: true, 
        token, 
        userGroupId: user.usergroupid, 
        clientId: user.client_id 
      });
    } else {
      res.status(401).json({ error: 'Invalid username or password' });
    }
  });
});

// Get TSS job numbers for the Multipliers page with optional "show all jobs" filter.
// Always calls proc with "Yes" to avoid MySQL NOT IN + NULL trap in the proc's "No" branch,
// then filters unbilled jobs at the application level using a separate IS NOT NULL query.
app.get('/api/jms/reports/tss-jobs', verifyToken, (req, res) => {
  const { clientId, month, year, alljobs } = req.query;
  if (!clientId || !month || !year) return res.status(400).json({ error: 'clientId, month, and year are required' });

  db.query(
    "CALL SP_GetTssNoforReport(?, 'Yes', ?, ?)",
    [clientId, parseInt(month), parseInt(year)],
    (err, results) => {
      if (err) return dbError(res, err, 'GET /api/jms/reports/tss-jobs');
      const allJobs = (results[0] || []).map(r => r.TSS_Job_No || r.tss_job_no).filter(Boolean);

      if (alljobs === 'Yes') {
        return res.json(allJobs);
      }

      // "No": return only jobs that have no rows in job_location_multiplier yet.
      // We filter here (not in the proc) to avoid the SQL NULL trap: if any row in
      // job_location_multiplier has TSS_Job_No = NULL, NOT IN returns UNKNOWN for every row.
      db.query(
        "SELECT DISTINCT TSS_Job_No FROM job_location_multiplier WHERE TSS_Job_No IS NOT NULL",
        (err2, billedResults) => {
          if (err2) return dbError(res, err2, 'GET /api/jms/reports/tss-jobs (billed filter)');
          const billedSet = new Set((billedResults || []).map(r => r.TSS_Job_No || r.tss_job_no));
          res.json(allJobs.filter(jobNo => !billedSet.has(jobNo)));
        }
      );
    }
  );
});

// ----- BILLING REPORT -----
// Get billing report (requires JOB_BILLING_REPORT: admin, htpl_admin, client)
app.get('/api/jms/reports/billing', verifyToken, requireRole('admin', 'htpl_admin', 'client'), (req, res) => {
  const { clientId, month, year } = req.query;

  if (!clientId || !month || !year) {
    return res.status(400).json({ error: 'Client ID, month, and year are required' });
  }

  db.query(
    "CALL SP_GetReportBillingFinal(?, ?, ?)",
    [clientId, parseInt(month), parseInt(year)],
    (err, results) => {
      if (err) {
        console.error('Error fetching billing report:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      // Map SQL field names to frontend field names
      // SQL returns: Client_Name, TSS_Job_No, Job_Name, Job_Type, Total_Locations, Time_Diff, hours, Job_Actu_Bill_Hrs
      const mappedResults = (results[0] || []).map(row => ({
        jobNo: row.TSS_Job_No,
        jobName: row.Job_Name,
        clientName: row.Client_Name,
        jobType: row.Job_Type,
        totalLocations: row.Total_Locations,
        surveyHours: row.Time_Diff,           // Survey Hours (Time_Diff)
        totalSurveyHours: row.hours,          // Total Survey Hours (hours)
        multiplierSum: row.Job_Actu_Bill_Hrs  // Total Billing Hours
      }));
      res.json(mappedResults);
    }
  );
});

// Export billing report as XLSX (with totals row)
app.get('/api/jms/reports/billing/export', verifyToken, requireRole('admin', 'htpl_admin', 'client'), (req, res) => {
  const { clientId, month, year } = req.query;

  if (!clientId || !month || !year) {
    return res.status(400).json({ error: 'Client ID, month, and year are required' });
  }

  db.query(
    "CALL SP_GetReportBillingFinal(?, ?, ?)",
    [clientId, parseInt(month), parseInt(year)],
    async (err, results) => {
      if (err) {
        console.error('Error fetching billing report for export:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }

      const rows = (results[0] || []).map((row) => ({
        jobNo: row.TSS_Job_No || '',
        jobName: row.Job_Name || '',
        jobType: row.Job_Type || '',
        totalLocations: parseFloat(row.Total_Locations || 0),
        surveyHours: parseFloat(row.Time_Diff || 0),
        totalSurveyHours: parseFloat(row.hours || 0),
        billingHours: parseFloat(row.Job_Actu_Bill_Hrs || 0),
      }));

      const totals = rows.reduce(
        (acc, row) => ({
          totalLocations: acc.totalLocations + row.totalLocations,
          surveyHours: acc.surveyHours + row.surveyHours,
          totalSurveyHours: acc.totalSurveyHours + row.totalSurveyHours,
          billingHours: acc.billingHours + row.billingHours,
        }),
        { totalLocations: 0, surveyHours: 0, totalSurveyHours: 0, billingHours: 0 }
      );

      try {
        const workbook = new ExcelJS.Workbook();
        const worksheet = workbook.addWorksheet('Billing Report');

        worksheet.columns = [
          { header: 'Job Name', key: 'jobName', width: 45 },
          { header: 'Job Type', key: 'jobType', width: 20 },
          { header: 'No. of Locations', key: 'totalLocations', width: 18 },
          { header: 'Survey Hours', key: 'surveyHours', width: 16 },
          { header: 'Total Survey Hours', key: 'totalSurveyHours', width: 20 },
          { header: 'Total Billing Hours', key: 'billingHours', width: 20 },
        ];

        rows.forEach((row) => {
          worksheet.addRow({
            jobName: `${row.jobNo} - ${row.jobName}`,
            jobType: row.jobType,
            totalLocations: row.totalLocations,
            surveyHours: row.surveyHours,
            totalSurveyHours: row.totalSurveyHours,
            billingHours: row.billingHours,
          });
        });

        const totalRow = worksheet.addRow({
          jobName: 'TOTAL',
          jobType: '',
          totalLocations: totals.totalLocations,
          surveyHours: totals.surveyHours,
          totalSurveyHours: totals.totalSurveyHours,
          billingHours: totals.billingHours,
        });

        worksheet.getRow(1).font = { bold: true };
        totalRow.font = { bold: true };

        const fileName = `billing_report_${clientId}_${month}_${year}.xlsx`;
        res.setHeader(
          'Content-Type',
          'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        );
        res.setHeader('Content-Disposition', `attachment; filename=${fileName}`);

        await workbook.xlsx.write(res);
        res.end();
      } catch (exportErr) {
        console.error('Error generating billing XLSX export:', exportErr);
        res.status(500).json({ error: 'Failed to generate export' });
      }
    }
  );
});

// ----- JOB PRIORITY -----
// Get priority info for a job
app.get('/api/jms/jobs/:jobNo/priority', verifyToken, (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_GetPriorityinfo(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error fetching priority info:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0] ? results[0][0] : null);
  });
});

// ----- DASHBOARD STATS -----
// Get dashboard summary (jobs count by status)
app.get('/api/jms/dashboard/summary', verifyToken, (req, res) => {
  db.query("CALL sp_GetDashboardSummary()", (err, results) => {
    if (err) return dbError(res, err, 'GET /api/jms/dashboard/summary');
    res.json(results[0]);
  });
});

// Get dashboard jobs (matching HTPL Dashboard PopulateDashboard - returns jobs + statuses)
app.get('/api/jms/dashboard/jobs', verifyToken, (req, res) => {
  let { clientId, month, year } = req.query;
  
  // Parse parameters like HTPL does
  let pClientId = String(clientId || '0');
  // Enforce client isolation: a client user may only read their own clientIds.
  if (req.userRole === 'client') {
    const scoped = scopeClientId(req, pClientId);
    if (scoped === null) return res.status(403).json({ error: 'Forbidden: client not allowed for this clientId' });
    pClientId = scoped;
  }
  const pMonth = parseInt(month) || 0;
  const pYear = parseInt(year) || 0;

  // SP_GetJobs returns 2 result sets: jobs and statuses (matching HTPL)
  db.query("CALL SP_GetJobs(?, ?, ?)", [pClientId, pMonth, pYear], (err, results) => {
    if (err) {
      console.error('Error fetching dashboard jobs:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    const jobs = results[0] || [];
    const statuses = results[1] || [];
    
    // Merge priority info from job_priority table
    if (jobs.length === 0) return res.json({ jobs, statuses });
    
    const jobNos = jobs.map(j => j.TSS_Job_No || j.tss_job_no).filter(Boolean);
    if (jobNos.length === 0) return res.json({ jobs, statuses });
    
    db.query(
      "CALL sp_GetJobPrioritiesByCsv(?)",
      [jobNos.join(',')],
      (err2, priorityCall) => {
        if (err2) {
          console.error('Error fetching priority info for dashboard:', err2.message);
          return res.json({ jobs, statuses });
        }
        const priorityResults = priorityCall[0] || [];
        const priorityMap = {};
        (priorityResults || []).forEach(p => {
          priorityMap[p.TSS_Job_No] = p.Priority;
        });
        const mergedJobs = jobs.map(job => ({
          ...job,
          priority: priorityMap[job.TSS_Job_No || job.tss_job_no] || 0
        }));
        res.json({ jobs: mergedJobs, statuses });
      }
    );
  });
});

// Get job details for popup (matching HTPL getmultiplierrecored)
app.get('/api/jms/jobs/:jobNo/details', verifyToken, (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_GetJobinfo(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error fetching job details:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0] ? results[0][0] : null);
  });
});

// Get job locations for popup (matching HTPL tbLocDetails)
app.get('/api/jms/jobs/:jobNo/locations', verifyToken, (req, res) => {
  const { jobNo } = req.params;

  db.query("CALL SP_GetLocations(?)", [jobNo], (err, results) => {
    if (err) {
      console.error('Error fetching job locations:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0] || []);
  });
});

// Update job status (matching HTPL dropdown change)
app.post('/api/jms/jobs/:jobNo/status', verifyToken, requireRole(...ROLES_JOB_WRITE), (req, res) => {
  const { jobNo } = req.params;
  const { status, updatedBy } = req.body;

  db.query(
    "CALL sp_SetJobStatusDirect(?, ?, ?)",
    [jobNo, status, updatedBy || 'Admin'],
    (err) => {
      if (err) return dbError(res, err, 'POST /api/jms/jobs/:jobNo/status');
      res.json({ success: true, message: 'Status updated successfully' });
    }
  );
});

// Update job expected delivery date
app.post('/api/jms/jobs/:jobNo/expected-date', verifyToken, requireRole(...ROLES_JOB_WRITE), (req, res) => {
  const { jobNo } = req.params;
  const { expectedDate, updatedBy } = req.body;

  db.query(
    "CALL sp_SetJobExpectedDate(?, ?, ?)",
    [jobNo, expectedDate, updatedBy || 'Admin'],
    (err) => {
      if (err) return dbError(res, err, 'POST /api/jms/jobs/:jobNo/expected-date');
      res.json({ success: true, message: 'Expected delivery date updated successfully' });
    }
  );
});

// Get all job numbers (for dropdowns)
app.get('/api/jms/job-numbers', verifyToken, (req, res) => {
  db.query("CALL sp_get_all_jobnos()", (err, results) => {
    if (err) {
      console.error('Error fetching job numbers:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// =====================================================
// TSS Groups & Job Assignment API Endpoints
// =====================================================

// ----- TSS GROUPS -----
// Get all groups
app.get('/api/tss/groups', verifyToken, (req, res) => {
  db.query("CALL SP_GetTSSGroups()", (err, results) => {
    if (err) {
      console.error('Error fetching TSS groups:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Add new group (admin only)
app.post('/api/tss/groups', verifyToken, requireRole('admin'), (req, res) => {
  const { groupName, description } = req.body;
  if (!groupName) {
    return res.status(400).json({ error: 'Group name is required' });
  }
  db.query("CALL SP_AddTSSGroup(?, ?, ?)", [groupName, description || null, req.userId], (err, results) => {
    if (err) {
      console.error('Error adding TSS group:', err);
      if (err.code === 'ER_DUP_ENTRY') {
        return res.status(400).json({ error: 'Group name already exists' });
      }
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true, groupId: results[0]?.[0]?.group_id });
  });
});

// Update group (admin only)
app.put('/api/tss/groups/:groupId', verifyToken, requireRole('admin'), (req, res) => {
  const { groupId } = req.params;
  const { groupName, description, isActive } = req.body;
  db.query("CALL SP_UpdateTSSGroup(?, ?, ?, ?)", [groupId, groupName, description || null, isActive ?? 1], (err) => {
    if (err) {
      console.error('Error updating TSS group:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true });
  });
});

// Delete group (admin only - soft delete)
app.delete('/api/tss/groups/:groupId', verifyToken, requireRole('admin'), (req, res) => {
  const { groupId } = req.params;
  db.query("CALL SP_DeleteTSSGroup(?)", [groupId], (err) => {
    if (err) {
      console.error('Error deleting TSS group:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true });
  });
});

// ----- TSS GROUP MEMBERS -----
// Get members of a group
app.get('/api/tss/groups/:groupId/members', verifyToken, (req, res) => {
  const { groupId } = req.params;
  db.query("CALL SP_GetTSSGroupMembers(?)", [groupId], (err, results) => {
    if (err) {
      console.error('Error fetching group members:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Add member to group (admin only)
app.post('/api/tss/groups/:groupId/members', verifyToken, requireRole('admin'), (req, res) => {
  const { groupId } = req.params;
  const { userId, isLeader } = req.body;
  if (!userId) {
    return res.status(400).json({ error: 'User ID is required' });
  }
  db.query("CALL SP_AddTSSGroupMember(?, ?, ?)", [groupId, userId, isLeader ? 1 : 0], (err, results) => {
    if (err) {
      console.error('Error adding group member:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true });
  });
});

// Remove member from group (admin only)
app.delete('/api/tss/groups/:groupId/members/:userId', verifyToken, requireRole('admin'), (req, res) => {
  const { groupId, userId } = req.params;
  db.query("CALL SP_RemoveTSSGroupMember(?, ?)", [groupId, userId], (err) => {
    if (err) {
      console.error('Error removing group member:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true });
  });
});

// Get group info for the logged-in user
app.get('/api/tss/my-group', verifyToken, (req, res) => {
  db.query("CALL SP_GetUserGroup(?)", [req.userId], (err, results) => {
    if (err) {
      console.error('Error fetching user group:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0] || []);
  });
});

// Get all group users (for admin dropdown when managing groups)
app.get('/api/tss/group-users', verifyToken, requireRole('admin'), (req, res) => {
  db.query("CALL sp_GetGroupUsersJMS()", (err, results) => {
    if (err) return dbError(res, err, 'GET /api/tss/group-users');
    res.json(results[0]);
  });
});

// Get all user-to-TSS-group assignments (admin only)
app.get('/api/tss/user-group-assignments', verifyToken, requireRole('admin'), (req, res) => {
  db.query("CALL sp_GetUserGroupAssignments()", (err, results) => {
    if (err) return dbError(res, err, 'GET /api/tss/user-group-assignments');
    res.json(results[0]);
  });
});

// ----- JOB ASSIGNMENTS -----
// Assign job to a group member (group leader or admin)
app.post('/api/tss/assignments', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { tssJobNo, locationId, groupId, assignedTo, dueDate, notes } = req.body;
  if (!tssJobNo || !groupId || !assignedTo) {
    return res.status(400).json({ error: 'Job number, group, and assignee are required' });
  }
  db.query(
    "CALL SP_AssignJobToMember(?, ?, ?, ?, ?, ?, ?)",
    [tssJobNo, locationId || null, groupId, assignedTo, req.userId, dueDate || null, notes || null],
    (err, results) => {
      if (err) {
        console.error('Error assigning job:', err);
        return res.status(500).json({ error: 'Database error', details: err.message });
      }
      res.json({ success: true, assignmentId: results[0]?.[0]?.assignment_id });
    }
  );
});

// Get job assignments for a group
app.get('/api/tss/assignments/group/:groupId', verifyToken, (req, res) => {
  const { groupId } = req.params;
  db.query("CALL SP_GetGroupJobAssignments(?)", [groupId], (err, results) => {
    if (err) {
      console.error('Error fetching group assignments:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Get job assignments for the logged-in user
app.get('/api/tss/assignments/my', verifyToken, (req, res) => {
  db.query("CALL SP_GetUserJobAssignments(?)", [req.userId], (err, results) => {
    if (err) {
      console.error('Error fetching user assignments:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json(results[0]);
  });
});

// Update assignment status
app.put('/api/tss/assignments/:assignmentId/status', verifyToken, (req, res) => {
  const { assignmentId } = req.params;
  const { status } = req.body;
  const validStatuses = ['ASSIGNED', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED'];
  if (!validStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid status. Must be: ' + validStatuses.join(', ') });
  }
  db.query("CALL SP_UpdateJobAssignmentStatus(?, ?)", [assignmentId, status], (err) => {
    if (err) {
      console.error('Error updating assignment status:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true });
  });
});

// Delete assignment (admin or group leader)
app.delete('/api/tss/assignments/:assignmentId', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { assignmentId } = req.params;
  db.query("CALL SP_DeleteJobAssignment(?)", [assignmentId], (err) => {
    if (err) {
      console.error('Error deleting assignment:', err);
      return res.status(500).json({ error: 'Database error', details: err.message });
    }
    res.json({ success: true });
  });
});

// Get available jobs for assignment (jobs not yet fully assigned)
app.get('/api/tss/available-jobs', verifyToken, (req, res) => {
  db.query("CALL sp_GetAvailableJobsForAssign()", (err, results) => {
    if (err) return dbError(res, err, 'GET /api/tss/available-jobs');
    res.json(results[0]);
  });
});

// Get locations for a job (for assignment)
app.get('/api/tss/jobs/:jobNo/locations', verifyToken, (req, res) => {
  const { jobNo } = req.params;
  db.query("CALL sp_GetJobLocationsForAssign(?)", [jobNo], (err, results) => {
    if (err) return dbError(res, err, 'GET /api/tss/jobs/:jobNo/locations');
    res.json(results[0]);
  });
});

// =====================================================
// Staff Job Assignments (TC Data Entry Groups)
// =====================================================

const mapGroupNameToStaffType = (groupName) => {
  if (!groupName || typeof groupName !== 'string') return null;
  // Supports names like "Group A", "Team B", or plain "C"
  const match = groupName.toUpperCase().match(/\b(?:GROUP|TEAM)?\s*([A-G])\b/);
  if (!match) return null;
  return match[1].charCodeAt(0) - 64; // A=>1 ... G=>7
};

const resolveEffectiveGroupId = (req, requestedGroupId, callback) => {
  const parsedRequested = requestedGroupId ? parseInt(requestedGroupId, 10) : null;

  if (req.userRole === 'admin') {
    if (!parsedRequested) {
      const err = new Error('groupId is required');
      err.status = 400;
      return callback(err);
    }
    return callback(null, parsedRequested);
  }

  // For group users, always resolve from membership to avoid mismatches/tampering.
  db.query(
    "CALL sp_GetEffectiveGroupId(?)",
    [req.userId],
    (err, callRows) => {
      if (err) return callback(err);
      const rows = callRows[0] || [];
      if (!rows || rows.length === 0) {
        const noGroupErr = new Error('No active TSS group mapping found for this user');
        noGroupErr.status = 403;
        return callback(noGroupErr);
      }
      const effectiveGroupId = rows[0].group_id;

      if (parsedRequested && parsedRequested !== effectiveGroupId) {
        const forbiddenErr = new Error('You can only access your own group data');
        forbiddenErr.status = 403;
        return callback(forbiddenErr);
      }

      callback(null, effectiveGroupId);
    }
  );
};

const resolveStaffTypeForGroup = (groupId, callback) => {
  db.query(
    "CALL sp_GetGroupNameById(?)",
    [groupId],
    (err, callRows) => {
      if (err) return callback(err);

      const rows = callRows[0] || [];
      // Legacy/default behavior: StaffType = numeric group id
      let staffType = parseInt(groupId, 10);

      // Group names (Group A..G) map to StaffType 1..7 in staff records.
      const groupName = rows?.[0]?.group_name;
      const mapped = mapGroupNameToStaffType(groupName);
      if (mapped) {
        staffType = mapped;
      }

      callback(null, staffType);
    }
  );
};

const parseDateParts = (dateStr) => {
  const m = String(dateStr || '').match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const year = parseInt(m[1], 10);
  const month = parseInt(m[2], 10);
  const day = parseInt(m[3], 10);
  if (!year || month < 1 || month > 12 || day < 1 || day > 31) return null;
  return { year, month, day };
};

// =====================================================================
// Job time tracking helpers (see migration/15_staff_job_time_tracking.sql)
//
// TERMINOLOGY, taken from the supervisor's paper sheet:
//   "DE Start / End"    = start_datetime / finish_datetime. Wall-clock
//                         data-entry LABOUR. Aliased de_start / de_finish.
//   "Video Start / End" = the segment of survey FOOTAGE processed.
// They are different numbers and must never be substituted for one another.
//
// Durations always cross this boundary as *_seconds (INT). Never decimal
// hours - the sheet writes H.MM ("3.45" is 3h45m) while the billing
// procedures write decimal hours (3h45m is 3.75), and the two are
// confusable. Formatting happens in the UI.
// =====================================================================

// Video times are times-of-day, and the sheet writes end-of-day as "24:00".
// MySQL's TIME type accepts '24:00:00', and the procedures anchor it onto the
// survey period's own date, so it becomes midnight of the next day with no
// special case. Anything past 24:00 is rejected here rather than silently
// wrapping inside MySQL.
const parseVideoTime = (value) => {
  if (value === undefined || value === null || value === '') return null;
  const m = String(value).trim().match(/^(\d{1,2}):([0-5]\d)(?::([0-5]\d))?$/);
  if (!m) return undefined; // undefined = malformed, distinct from "not supplied"
  const h = parseInt(m[1], 10);
  const mi = parseInt(m[2], 10);
  const s = m[3] ? parseInt(m[3], 10) : 0;
  if (h > 24 || (h === 24 && (mi > 0 || s > 0))) return undefined;
  return `${String(h).padStart(2, '0')}:${String(mi).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
};

// "YYYY-MM-DD HH:MM[:SS]" or the ISO "T" form, kept as a literal wall clock.
// Deliberately NOT passed through new Date(): these are wall-clock labels, and
// constructing a Date here would re-introduce exactly the timezone shift that
// toWallClock (index.js ~2099) exists to undo.
const parseWallClockDateTime = (value) => {
  if (value === undefined || value === null || value === '') return null;
  const m = String(value).trim()
    .match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):([0-5]\d)(?::([0-5]\d))?$/);
  if (!m) return undefined;
  const [, y, mo, d, h, mi, s] = m;
  if (+mo < 1 || +mo > 12 || +d < 1 || +d > 31 || +h > 23) return undefined;
  return `${y}-${mo}-${d} ${h}:${mi}:${s || '00'}`;
};

// Group resolution for REPORTS.
//
// resolveEffectiveGroupId cannot be reused as-is: it hard-fails an admin with
// 400 when groupId is absent (index.js ~3193), which is precisely the
// "all groups" case a cross-group report exists to serve. Admin may span
// groups (null => every group); everyone else delegates to the existing
// helper, so there is still exactly ONE place that decides membership.
const resolveReportGroupId = (req, requestedGroupId, callback) => {
  if (req.userRole === 'admin') {
    const raw = requestedGroupId;
    if (raw === undefined || raw === null || raw === '' || raw === 'all') {
      return callback(null, null);
    }
    const parsed = parseInt(raw, 10);
    if (!parsed) {
      const err = new Error('groupId must be a number or "all"');
      err.status = 400;
      return callback(err);
    }
    return callback(null, parsed);
  }
  return resolveEffectiveGroupId(req, requestedGroupId, callback);
};

// Ownership check shared by the session mutation routes. Admin may touch any
// session; a group user only their own group's.
const assertSessionInScope = (req, sessionId, callback) => {
  db.query("CALL sp_GetAssignmentForFinish(?)", [sessionId], (err, callRows) => {
    if (err) return callback(err);
    const rows = callRows[0] || [];
    if (!rows.length) {
      const e = new Error('Session not found');
      e.status = 404;
      return callback(e);
    }
    if (req.userRole === 'admin') return callback(null);

    resolveEffectiveGroupId(req, null, (groupErr, effectiveGroupId) => {
      if (groupErr) return callback(groupErr);
      if (rows[0].group_id !== effectiveGroupId) {
        const e = new Error('You can only change sessions for your own group');
        e.status = 403;
        return callback(e);
      }
      return callback(null);
    });
  });
};

// Get present staff members for a group.
// Staff mapping supports both:
// 1) legacy direct mapping (StaffType == group_id)
// 2) Group A..G name mapping (A=>1 ... G=>7)
app.get('/api/tss/group-staff-present', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { groupId, date } = req.query;
  const targetDate = date || new Date().toISOString().slice(0, 10);

  const dateParts = parseDateParts(targetDate);
  if (!dateParts) {
    return res.status(400).json({ error: 'Invalid date format. Use YYYY-MM-DD' });
  }

  resolveEffectiveGroupId(req, groupId, (groupErr, effectiveGroupId) => {
    if (groupErr) {
      const status = groupErr.status || 500;
      return res.status(status).json({ error: groupErr.message });
    }

    resolveStaffTypeForGroup(effectiveGroupId, (staffTypeErr, staffType) => {
      if (staffTypeErr) {
        console.error('Error resolving staff type for group:', staffTypeErr);
        return res.status(500).json({ error: 'Database error', details: staffTypeErr.message });
      }

      const { year, month, day } = dateParts;
      db.query("CALL sp_GetGroupStaffByDate(?, ?, ?, ?, ?)", [year, month, day, staffType, 1], (err, callResults) => {
        if (err) return dbError(res, err, 'GET /api/tss/group-staff-present');
        res.json((callResults && callResults[0]) || []);
      });
    });
  });
});

// Get all staff members for a group (including absent, for attendance view)
app.get('/api/tss/group-staff-all', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { groupId, date } = req.query;
  const targetDate = date || new Date().toISOString().slice(0, 10);

  const dateParts = parseDateParts(targetDate);
  if (!dateParts) {
    return res.status(400).json({ error: 'Invalid date format. Use YYYY-MM-DD' });
  }

  resolveEffectiveGroupId(req, groupId, (groupErr, effectiveGroupId) => {
    if (groupErr) {
      const status = groupErr.status || 500;
      return res.status(status).json({ error: groupErr.message });
    }

    resolveStaffTypeForGroup(effectiveGroupId, (staffTypeErr, staffType) => {
      if (staffTypeErr) {
        console.error('Error resolving staff type for group:', staffTypeErr);
        return res.status(500).json({ error: 'Database error', details: staffTypeErr.message });
      }

      const { year, month, day } = dateParts;
      db.query("CALL sp_GetGroupStaffByDate(?, ?, ?, ?, ?)", [year, month, day, staffType, 0], (err, callResults) => {
        if (err) return dbError(res, err, 'GET /api/tss/group-staff-all');
        res.json((callResults && callResults[0]) || []);
      });
    });
  });
});

// Start a staff job assignment.
//
// The admin has chosen the job, the location, ONE of that job's survey
// timings (surveyDateId), and the point in that footage the employee is
// starting from. How far they get is NOT known yet - Finish captures the end.
// A job with no survey timings recorded still works, with the slice empty.
app.post('/api/tss/staff-job-assign', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const {
    staffId, jobNo, locationId, groupId,
    surveyDateId, videoStart, videoEnd, notes, allowOverlap, qaCheck,
  } = req.body;

  // QA Check is picked in the Job No list instead of a job number, so it
  // needs no location or survey slice (migration 22).
  const isQa = !!qaCheck;
  if (!staffId) {
    return res.status(400).json({ error: 'staffId is required' });
  }
  if (!isQa && (!jobNo || !locationId)) {
    return res.status(400).json({ error: 'staffId, jobNo, and locationId are required' });
  }

  // Survey marks carry the DATE as well as the time (migration 23): a survey
  // timing can span several days, so "10:00" alone cannot say which day of
  // footage is meant. The UI turns the sheet's 24:00 into 00:00 next day.
  const vStart = parseWallClockDateTime(videoStart);
  const vEnd = parseWallClockDateTime(videoEnd);
  if (vStart === undefined || vEnd === undefined) {
    return res.status(400).json({ error: 'Survey times must be YYYY-MM-DD HH:MM' });
  }
  // Only the START is required at assign time. Nobody knows how far the
  // employee will get, so the end is captured at Finish. A start with no end
  // is therefore the normal shape of an open session, not an error.
  if (surveyDateId && !vStart) {
    return res.status(400).json({
      error: 'Enter the survey time this employee is starting from',
    });
  }
  // An end with no start is the one meaningless combination - nothing to
  // measure it from.
  if (vEnd && !vStart) {
    return res.status(400).json({
      error: 'A survey end time needs a start time to measure from',
    });
  }

  // Overriding the non-overlap rule is a deliberate act and must be
  // attributable - the procedure records the reason in the audit journal.
  if (allowOverlap && !String(notes || '').trim()) {
    return res.status(400).json({ error: 'A note is required when allowing an overlapping video segment' });
  }

  resolveEffectiveGroupId(req, groupId, (groupErr, effectiveGroupId) => {
    if (groupErr) {
      const status = groupErr.status || 500;
      return res.status(status).json({ error: groupErr.message });
    }

    // pQaCheck (11th): 1 = QA Check session. The procedure stores it as
    // job 'QA Check' with no location or survey slice.
    db.query(
      "CALL sp_StartStaffSession(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      isQa
        ? [staffId, null, null, null, null, null,
           req.userId, effectiveGroupId, notes || null, 0, 1]
        : [staffId, jobNo, locationId, surveyDateId || null, vStart, vEnd,
           req.userId, effectiveGroupId, notes || null, allowOverlap ? 1 : 0, 0],
      (err, results) => {
        if (err) return refDataError(res, err, 'POST /api/tss/staff-job-assign');
        const row = results?.[0]?.[0] || {};
        return res.json({ success: true, id: row.id, ...row });
      }
    );
  });
});

// Finish a staff job assignment.
//
// This is where the survey END time is recorded - at assign time only the
// start was known. It also stops the work clock and stores the difference.
// The procedure re-checks the full video overlap here, because this is the
// first point at which both ends of the segment exist.
//
// videoEnd is REQUIRED whenever the session has a survey start to
// measure from, but that check is NOT duplicated here: the route would have
// to re-read the row to know, and sp_FinishStaffSession already has it in
// hand. It SIGNALs, refDataError maps that to a 409 with the message. The
// Finish screen stops it reaching the server in the first place.
app.put('/api/tss/staff-job-assign/:id/finish', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { id } = req.params;
  const { videoEnd, notes } = req.body || {};

  // Date + time, as at Start (migration 23).
  const vEnd = parseWallClockDateTime(videoEnd);
  if (vEnd === undefined) {
    return res.status(400).json({ error: 'Survey end time must be YYYY-MM-DD HH:MM' });
  }

  const doFinish = () => {
    db.query(
      "CALL sp_FinishStaffSession(?, ?, ?, ?)",
      [id, vEnd, req.userId, notes || null],
      (err, results) => {
        if (err) return refDataError(res, err, 'PUT /api/tss/staff-job-assign/:id/finish');
        const row = results?.[0]?.[0] || {};
        return res.json({ success: true, ...row });
      }
    );
  };

  if (req.userRole === 'group') {
    resolveEffectiveGroupId(req, null, (groupErr, effectiveGroupId) => {
      if (groupErr) {
        const status = groupErr.status || 500;
        return res.status(status).json({ error: groupErr.message });
      }

      db.query(
        "CALL sp_GetAssignmentForFinish(?)",
        [id],
        (checkErr, checkCall) => {
          if (checkErr) return dbError(res, checkErr, 'finish assignment (ownership check)');
          const rows = checkCall[0] || [];
          if (!rows || rows.length === 0 || rows[0].finish_datetime) {
            return res.status(404).json({ error: 'Assignment not found or already finished' });
          }
          if (rows[0].group_id !== effectiveGroupId) {
            return res.status(403).json({ error: 'You can only finish assignments for your own group' });
          }
          return doFinish();
        }
      );
    });
  } else {
    doFinish();
  }
});

// Get active (unfinished) staff job assignments for a group
app.get('/api/tss/staff-job-assignments/active', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { groupId } = req.query;

  resolveEffectiveGroupId(req, groupId, (groupErr, effectiveGroupId) => {
    if (groupErr) {
      const status = groupErr.status || 500;
      return res.status(status).json({ error: groupErr.message });
    }

    db.query("CALL SP_GetActiveStaffJobAssignments(?)", [effectiveGroupId], (err, results) => {
      if (err) return dbError(res, err, 'GET /api/tss/staff-job-assignments/active');
      return res.json(results[0] || []);
    });
  });
});

// Get staff job assignments for a group by date
app.get('/api/tss/staff-job-assignments/by-date', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { groupId } = req.query;
  const { date } = req.query;
  const targetDate = date || new Date().toISOString().slice(0, 10);
  const dateParts = parseDateParts(targetDate);
  if (!dateParts) {
    return res.status(400).json({ error: 'Invalid date format. Use YYYY-MM-DD' });
  }

  resolveEffectiveGroupId(req, groupId, (groupErr, effectiveGroupId) => {
    if (groupErr) {
      const status = groupErr.status || 500;
      return res.status(status).json({ error: groupErr.message });
    }

    db.query("CALL SP_GetStaffJobAssignmentsByDate(?, ?)", [effectiveGroupId, targetDate], (err, results) => {
      if (err) return dbError(res, err, 'GET /api/tss/staff-job-assignments/by-date');
      return res.json(results[0] || []);
    });
  });
});

// =====================================================================
// Job Time Tracking
//
// Two axes, both from the supervisor's paper sheet:
//   VIDEO = which segment of survey footage was processed -> job progress
//   DE    = wall-clock labour time                        -> hours worked
//
// Durations cross this boundary as *_seconds. The procedures also emit a
// display-only *_hhmm ('03:45'); never a decimal-hours column, which would
// collide with the billing report's own convention.
//
// Datetimes arrive pre-formatted as 'YYYY-MM-DDTHH:MM:SS' from DATE_FORMAT
// in SQL, so no toWallClock shim is needed here - and unlike the shim, it
// cannot be forgotten on a new route.
// =====================================================================

// Job reference data: readable by anyone who can see jobs, not group-owned.
const ROLES_JOB_TIME_READ = ['admin', 'group', 'htpl_admin', 'htpl_user', 'staff_admin'];

// Survey windows for a job (the target: 09:00-20:00 = 11h per location)
app.get('/api/tss/jobs/:jobNo/survey-windows', verifyToken, requireRole(...ROLES_JOB_TIME_READ), (req, res) => {
  db.query("CALL sp_GetJobSurveyWindows(?)", [req.params.jobNo], (err, results) => {
    if (err) return dbError(res, err, 'GET /api/tss/jobs/:jobNo/survey-windows');
    return res.json({ periods: results[0] || [], totals: (results[1] || [])[0] || null });
  });
});

// Progress for one (job, location): covered vs planned, and where to resume
app.get('/api/tss/jobs/:jobNo/locations/:locationId/progress', verifyToken, requireRole(...ROLES_JOB_TIME_READ), (req, res) => {
  db.query(
    "CALL sp_GetJobLocationProgress(?, ?)",
    [req.params.jobNo, req.params.locationId],
    (err, results) => {
      if (err) return dbError(res, err, 'GET /api/tss/jobs/:jobNo/locations/:locationId/progress');
      return res.json({
        periods: results[0] || [],
        totals: (results[1] || [])[0] || null,
        // Sessions that cannot be attributed to a survey period. Surfaced
        // rather than dropped, so a zero is explained instead of mysterious.
        unattributed: results[2] || [],
      });
    }
  );
});

// Whole-job coverage: every location x every survey period
app.get('/api/tss/jobs/:jobNo/coverage', verifyToken, requireRole(...ROLES_JOB_TIME_READ), (req, res) => {
  db.query("CALL sp_GetJobCoverageSummary(?)", [req.params.jobNo], (err, results) => {
    if (err) return dbError(res, err, 'GET /api/tss/jobs/:jobNo/coverage');
    return res.json({
      byLocationPeriod: results[0] || [],
      byLocation: results[1] || [],
      jobTotal: (results[2] || [])[0] || null,
    });
  });
});

// Backfill a completed session for a past day (the retrospective path the
// paper process needs - a forgotten Start must not mean lost hours)
app.post('/api/tss/staff-sessions/manual', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const {
    staffId, jobNo, locationId, groupId, surveyDateId,
    deStart, deFinish, videoStartTime, videoEndTime, reason, allowOverlap,
  } = req.body;

  if (!staffId || !jobNo || !locationId) {
    return res.status(400).json({ error: 'staffId, jobNo, and locationId are required' });
  }
  if (!String(reason || '').trim()) {
    return res.status(400).json({ error: 'A reason is required for a manual entry' });
  }

  const dStart = parseWallClockDateTime(deStart);
  const dFinish = parseWallClockDateTime(deFinish);
  if (dStart === undefined || dFinish === undefined) {
    return res.status(400).json({ error: 'DE times must be YYYY-MM-DD HH:MM' });
  }
  if (!dStart || !dFinish) {
    return res.status(400).json({ error: 'Both DE start and DE end times are required' });
  }

  const vStart = parseVideoTime(videoStartTime);
  const vEnd = parseVideoTime(videoEndTime);
  if (vStart === undefined || vEnd === undefined) {
    return res.status(400).json({ error: 'Video times must be HH:MM (24:00 is allowed for end of day)' });
  }

  resolveEffectiveGroupId(req, groupId, (groupErr, effectiveGroupId) => {
    if (groupErr) {
      const status = groupErr.status || 500;
      return res.status(status).json({ error: groupErr.message });
    }

    db.query(
      "CALL sp_AddStaffSessionManual(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      [staffId, jobNo, locationId, surveyDateId || null, dStart, dFinish,
       vStart, vEnd, req.userId, effectiveGroupId, reason, allowOverlap ? 1 : 0],
      (err, results) => {
        if (err) return refDataError(res, err, 'POST /api/tss/staff-sessions/manual');
        const row = results?.[0]?.[0] || {};
        return res.json({ success: true, id: row.id, ...row });
      }
    );
  });
});

// Correct an existing session. Any omitted field is left unchanged.
app.put('/api/tss/staff-sessions/:id', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { id } = req.params;
  const {
    deStart, deFinish, videoStartTime, videoEndTime, surveyDateId, reason, allowOverlap,
  } = req.body || {};

  if (!String(reason || '').trim()) {
    return res.status(400).json({ error: 'A reason is required when adjusting a session' });
  }

  const dStart = parseWallClockDateTime(deStart);
  const dFinish = parseWallClockDateTime(deFinish);
  if (dStart === undefined || dFinish === undefined) {
    return res.status(400).json({ error: 'DE times must be YYYY-MM-DD HH:MM' });
  }
  const vStart = parseVideoTime(videoStartTime);
  const vEnd = parseVideoTime(videoEndTime);
  if (vStart === undefined || vEnd === undefined) {
    return res.status(400).json({ error: 'Video times must be HH:MM (24:00 is allowed for end of day)' });
  }

  assertSessionInScope(req, id, (scopeErr) => {
    if (scopeErr) {
      const status = scopeErr.status || 500;
      if (!scopeErr.status) return dbError(res, scopeErr, 'adjust session (scope check)');
      return res.status(status).json({ error: scopeErr.message });
    }

    db.query(
      "CALL sp_AdjustStaffSession(?, ?, ?, ?, ?, ?, ?, ?, ?)",
      [id, dStart, dFinish, vStart, vEnd, surveyDateId || null,
       req.userId, reason, allowOverlap ? 1 : 0],
      (err, results) => {
        if (err) return refDataError(res, err, 'PUT /api/tss/staff-sessions/:id');
        return res.json({ success: true, ...(results?.[0]?.[0] || {}) });
      }
    );
  });
});

// Abandon a session (the clean exit for one started in error or left open)
app.put('/api/tss/staff-sessions/:id/abandon', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { id } = req.params;
  const { reason } = req.body || {};

  if (!String(reason || '').trim()) {
    return res.status(400).json({ error: 'A reason is required when abandoning a session' });
  }

  assertSessionInScope(req, id, (scopeErr) => {
    if (scopeErr) {
      const status = scopeErr.status || 500;
      if (!scopeErr.status) return dbError(res, scopeErr, 'abandon session (scope check)');
      return res.status(status).json({ error: scopeErr.message });
    }

    db.query(
      "CALL sp_AbandonStaffSession(?, ?, ?)",
      [id, req.userId, reason],
      (err, results) => {
        if (err) return refDataError(res, err, 'PUT /api/tss/staff-sessions/:id/abandon');
        return res.json({ success: true, ...(results?.[0]?.[0] || {}) });
      }
    );
  });
});

// Who changed a session, when, and what the values were before
app.get('/api/tss/staff-sessions/:id/audit', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { id } = req.params;

  assertSessionInScope(req, id, (scopeErr) => {
    if (scopeErr) {
      const status = scopeErr.status || 500;
      if (!scopeErr.status) return dbError(res, scopeErr, 'session audit (scope check)');
      return res.status(status).json({ error: scopeErr.message });
    }

    db.query("CALL sp_GetStaffSessionAudit(?)", [id], (err, results) => {
      if (err) return dbError(res, err, 'GET /api/tss/staff-sessions/:id/audit');
      return res.json(results[0] || []);
    });
  });
});

// One day's sheet for a group - the digital replacement for the paper form
app.get('/api/tss/day-sheet', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { groupId } = req.query;
  const targetDate = req.query.date || new Date().toISOString().slice(0, 10);
  if (!parseDateParts(targetDate)) {
    return res.status(400).json({ error: 'Invalid date format. Use YYYY-MM-DD' });
  }

  resolveEffectiveGroupId(req, groupId, (groupErr, effectiveGroupId) => {
    if (groupErr) {
      const status = groupErr.status || 500;
      return res.status(status).json({ error: groupErr.message });
    }

    db.query(
      "CALL sp_GetStaffDaySheet(?, ?)",
      [effectiveGroupId, targetDate],
      (err, results) => {
        if (err) return dbError(res, err, 'GET /api/tss/day-sheet');
        return res.json({
          header: (results[0] || [])[0] || null,
          rows: results[1] || [],
          byStaff: results[2] || [],   // the sheet's right-margin totals
          byJob: results[3] || [],     // the sheet's top-right rollup
        });
      }
    );
  });
});

// Hours per employee per job over a date range.
// Admin may span every group (omit groupId, or pass "all"); a group user is
// always pinned to their own.
app.get('/api/tss/staff-time-report', verifyToken, requireRole('admin', 'group'), (req, res) => {
  const { groupId, staffId, jobNo, from, to } = req.query;

  if (!parseDateParts(from) || !parseDateParts(to)) {
    return res.status(400).json({ error: 'from and to are required, as YYYY-MM-DD' });
  }

  resolveReportGroupId(req, groupId, (groupErr, effectiveGroupId) => {
    if (groupErr) {
      const status = groupErr.status || 500;
      return res.status(status).json({ error: groupErr.message });
    }

    db.query(
      "CALL sp_GetStaffTimeReport(?, ?, ?, ?, ?)",
      [effectiveGroupId, staffId ? parseInt(staffId, 10) : null, jobNo || null, from, to],
      (err, results) => {
        if (err) return refDataError(res, err, 'GET /api/tss/staff-time-report');

        db.query("CALL sp_GetTimeSettings()", (setErr, setRows) => {
          const settings = {};
          if (!setErr) {
            (setRows[0] || []).forEach((s) => { settings[s.setting_key] = Number(s.setting_value); });
          }
          return res.json({
            detail: results[0] || [],
            byStaffDay: results[1] || [],
            byStaff: results[2] || [],
            byJob: results[3] || [],
            // Echoed so the page can explain why 8h30m of DE reads as 8h.
            meta: {
              groupId: effectiveGroupId,
              from,
              to,
              breakSeconds: settings.de_break_seconds ?? null,
              breakMinDaySeconds: settings.de_break_min_day_seconds ?? null,
            },
          });
        });
      }
    );
  });
});

// Time policy knobs (lunch break length and friends)
app.get('/api/tss/time-settings', verifyToken, requireRole('admin', 'group'), (req, res) => {
  db.query("CALL sp_GetTimeSettings()", (err, results) => {
    if (err) return dbError(res, err, 'GET /api/tss/time-settings');
    return res.json(results[0] || []);
  });
});

// Admin only: this moves everyone's paid hours.
app.put('/api/tss/time-settings', verifyToken, requireRole('admin'), (req, res) => {
  const { key, value } = req.body || {};
  if (!key || value === undefined || value === null || value === '') {
    return res.status(400).json({ error: 'key and value are required' });
  }
  if (!/^\d+$/.test(String(value))) {
    return res.status(400).json({ error: 'value must be a whole number of seconds' });
  }

  db.query(
    "CALL sp_SetTimeSetting(?, ?, ?)",
    [key, String(value), req.userId],
    (err, results) => {
      if (err) return refDataError(res, err, 'PUT /api/tss/time-settings');
      return res.json({ success: true, ...(results?.[0]?.[0] || {}) });
    }
  );
});

// Admin only: sweep sessions left open past the stale threshold.
// Deliberately explicit rather than lazily triggered from a read route -
// a GET must not mutate data, and the supervisor page polls.
app.post('/api/tss/staff-sessions/auto-close', verifyToken, requireRole('admin'), (req, res) => {
  const dryRun = req.body && req.body.dryRun ? 1 : 0;
  db.query(
    "CALL sp_AutoCloseStaleStaffSessions(?, ?)",
    [req.userId, dryRun],
    (err, results) => {
      if (err) return dbError(res, err, 'POST /api/tss/staff-sessions/auto-close');
      return res.json({
        success: true,
        sessions: results[0] || [],
        summary: (results[1] || [])[0] || null,
      });
    }
  );
});

// 404 handler for unmatched routes
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Centralized error handler — logs full detail server-side, returns a generic message.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err && err.message ? err.message : err);
  if (res.headersSent) return;
  res.status(500).json({ error: 'A server error occurred. Please try again.' });
});

// Start Server
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
