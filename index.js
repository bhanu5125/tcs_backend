const express = require("express");
const mysql = require("mysql2");
const db = require('./db');
const cors = require('cors');
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const app = express();
const PORT = 9000;
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ limit: "10mb", extended: true }));
const ExcelJS = require('exceljs');
const JWT_SECRET = "your-secret-key";
app.use(cors({
  origin: ['http://localhost:5174', 'http://localhost:5173', 'https://tcs.trafficcounting.com'],
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}));


// List of tables
const tables = [
  "attendance", "bankdetails", "department", "nlog", "salary", "salary_bk",
  "salary_old", "salarytest", "salcals", "smsenc", "staff", "staffdates",
  "tblsource", "tblsourcebk", "testenc", "updatedattendancerecords",
  "updatedsalrecords", "user", "usergroup"
];

// Dynamic Route for All Tables
app.get("/get/:table", (req, res) => {
  const table = req.params.table;

  if (!tables.includes(table)) {
    return res.status(400).json({ error: "Invalid table name" });
  }

  const query = `SELECT * FROM ??`;
  db.query(query, [table], (err, results) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    res.json(results);
  });
});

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

const verifyToken = (req, res, next) => {
  const token = req.headers["authorization"]?.split(" ")[1];

  if (!token) {
    return res.status(403).json({ message: "No token provided" });
  }

  jwt.verify(token, "your-secret-key", (err, decoded) => {
    if (err) {
      return res.status(401).json({ message: "Unauthorized" });
    }

    req.userId = decoded.userId;
    next();
  });
};


app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;

  try {
    const query = "SELECT * FROM user WHERE Username = ?";
    db.query(query, [username], async (err, results) => {
      if (err) {
        console.error("Database query error:", err);
        return res.status(500).json({ message: "Server error" });
      }

      if (results.length === 0) {
        return res.status(400).json({ message: "Invalid username or password" });
      }

      const user = results[0];

      const isMatch = await bcrypt.compare(password, user.Password);
      if (!isMatch) {
        return res.status(400).json({ message: "Invalid username or password" });
      }

      const token = jwt.sign({ userId: user.UserId }, "your-secret-key", {
        expiresIn: "1h",
      });

      const updateQuery = "UPDATE user SET LastLoginDate = NOW(6) WHERE UserId = ?";
      db.query(updateQuery, [user.UserId], (updateErr) => {
        if (updateErr) {
          console.error("Error updating LastLoginDate:", updateErr);
          // Don't block login, just log the error
        }
      });
      const userData = {
        userId: user.UserId,
        username: user.Username,
      };

      res.status(200).json({ authToken: token, user: userData });
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ message: "Server error" });
  }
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

app.get("/user/profile", verifyToken, async (req, res) => {
  try {
    const userId = req.userId; // Get the user ID from the request object

    // Fetch user data from the database
    const query = "SELECT * FROM user WHERE UserId = ?";
    db.query(query, [userId], (err, results) => {
      if (err) {
        console.error("Database query error:", err);
        return res.status(500).json({ message: "Server error" });
      }

      if (results.length === 0) {
        return res.status(404).json({ message: "User not found" });
      }

      const user = results[0];

      // Return user data (excluding sensitive information like password)
      const userData = {
        userId: user.UserId,
        username: user.Username,
      };

      res.status(200).json({ user: userData });
    });
  } catch (error) {
    console.error("Error fetching user profile:", error);
    res.status(500).json({ message: "Server error" });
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

// Start Server
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
