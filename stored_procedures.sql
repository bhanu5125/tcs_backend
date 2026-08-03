-- =====================================================================
-- TCS / Traffic JMS — Stored Procedures for previously-inline SQL
-- =====================================================================
-- This file creates a stored procedure for every raw SQL statement that
-- app.js used to run inline. The Node backend now only calls procedures
-- (CALL ...), which keeps SQL out of application code, centralizes it in
-- the database, and removes string-built queries from the request path.
--
-- Apply with:  mysql -u <user> -p <database> < backend/stored_procedures.sql
--
-- Notes:
--  * Day columns d1..d31 in staff_monthly_attendance are bit(1); `+0`
--    converts them to int. ELT(day, d1+0, ... d31+0) safely selects the
--    requested day without dynamic SQL on read paths.
--  * Save paths use dynamic SQL, but only with an INT day parameter that
--    is range-checked (1..31) first, so no user string is ever concatenated.
--  * Procedures already present in the schema (sp_GetEnc, sp_GetSalCals,
--    SP_GetUserGroup, SP_GetGroupStaffPresent, SP_StartStaffJobAssignment,
--    SP_FinishStaffJobAssignment, SP_GetActiveStaffJobAssignments,
--    SP_GetStaffJobAssignmentsByDate, etc.) are reused as-is and are NOT
--    redefined here.
-- =====================================================================

DELIMITER $$

-- ---------------------------------------------------------------------
-- Staff
-- ---------------------------------------------------------------------

-- Replaces inline SELECT in GET /api/getstaff
DROP PROCEDURE IF EXISTS `sp_GetStaffWithDept`$$
CREATE PROCEDURE `sp_GetStaffWithDept`()
BEGIN
  SELECT
    s.SId,
    s.Code,
    s.FirstName,
    s.LastName,
    s.Guardian,
    s.Address,
    s.PrimaryPhone,
    s.SecondaryPhone,
    CASE WHEN s.IsActive = BINARY 0x01 THEN 'InActive' ELSE 'Active' END AS IsActive,
    s.StaffType,
    s.DeptId,
    d.DeptName,
    s.CreatedDate,
    s.ModifiedDate,
    s.CreatedBy,
    s.ModifiedBy
  FROM staff s
  JOIN department d ON s.DeptId = d.ID;
END$$

-- ---------------------------------------------------------------------
-- Departments / lookups
-- ---------------------------------------------------------------------

-- Replaces inline SELECT in GET /api/get-deptname
DROP PROCEDURE IF EXISTS `sp_GetDeptNames`$$
CREATE PROCEDURE `sp_GetDeptNames`()
BEGIN
  SELECT ID, DeptName FROM department ORDER BY DeptName;
END$$

-- Replaces inline SELECT in GET /api/get-usergroups (legacy `usergroup` table)
DROP PROCEDURE IF EXISTS `sp_GetUserGroupsLegacy`$$
CREATE PROCEDURE `sp_GetUserGroupsLegacy`()
BEGIN
  SELECT UGId, UserGroup, `Desc` FROM usergroup ORDER BY UGId;
END$$

-- ---------------------------------------------------------------------
-- Salary calculation config (salcals is a single-row config table)
-- ---------------------------------------------------------------------

-- Replaces inline UPDATE in PUT /api/update-salary-calc
DROP PROCEDURE IF EXISTS `sp_SaveSalCalsConfig`$$
CREATE PROCEDURE `sp_SaveSalCalsConfig`(
  IN pBasic FLOAT, IN pHRA FLOAT, IN pPF FLOAT, IN pESI FLOAT, IN pTotalDays INT
)
BEGIN
  UPDATE salcals
     SET Basic = pBasic, HRA = pHRA, PF = pPF, ESI = pESI, TotalDays = pTotalDays;
END$$

-- ---------------------------------------------------------------------
-- Authentication / users
-- ---------------------------------------------------------------------

-- Replaces inline login SELECT in POST /api/login
DROP PROCEDURE IF EXISTS `sp_GetUserForLogin`$$
CREATE PROCEDURE `sp_GetUserForLogin`(IN pUsername VARCHAR(50))
BEGIN
  SELECT u.UserId, u.Username, u.Password, u.UserGroupId,
         ug.User_group AS RoleName,
         GROUP_CONCAT(DISTINCT uc.client_id) AS clientIds
  FROM users_JMS u
  JOIN usergroup_JMS ug ON u.UserGroupId = ug.UserGroupId
  LEFT JOIN user_client uc ON u.UserId = uc.userid
  WHERE u.Username = pUsername
  GROUP BY u.UserId, u.Username, u.Password, u.UserGroupId, ug.User_group;
END$$

-- Replaces inline profile SELECT in GET /user/profile
DROP PROCEDURE IF EXISTS `sp_GetUserProfileJMS`$$
CREATE PROCEDURE `sp_GetUserProfileJMS`(IN pUserId INT)
BEGIN
  SELECT u.UserId, u.Username, u.UserGroupId,
         ug.User_group AS RoleName,
         GROUP_CONCAT(DISTINCT uc.client_id) AS clientIds
  FROM users_JMS u
  JOIN usergroup_JMS ug ON u.UserGroupId = ug.UserGroupId
  LEFT JOIN user_client uc ON u.UserId = uc.userid
  WHERE u.UserId = pUserId
  GROUP BY u.UserId, u.Username, u.UserGroupId, ug.User_group;
END$$

-- Replaces inline UPDATE of LastLoginDate in POST /api/login
DROP PROCEDURE IF EXISTS `sp_UpdateLastLoginJMS`$$
CREATE PROCEDURE `sp_UpdateLastLoginJMS`(IN pUserId INT)
BEGIN
  UPDATE users_JMS SET LastLoginDate = NOW() WHERE UserId = pUserId;
END$$

-- Replaces inline SELECT Username FROM user (GET /api/get-user/:uid)
DROP PROCEDURE IF EXISTS `sp_GetUserByIdLegacy`$$
CREATE PROCEDURE `sp_GetUserByIdLegacy`(IN pUid INT)
BEGIN
  SELECT Username FROM user WHERE UserId = pUid;
END$$

-- Replaces inline JMS-user SELECT fallback (GET /api/get-user/:uid)
DROP PROCEDURE IF EXISTS `sp_GetUserByIdJMS`$$
CREATE PROCEDURE `sp_GetUserByIdJMS`(IN pUid INT)
BEGIN
  SELECT u.Username, u.UserGroupId, ug.User_group AS RoleName
  FROM users_JMS u
  JOIN usergroup_JMS ug ON u.UserGroupId = ug.UserGroupId
  WHERE u.UserId = pUid;
END$$

-- Replaces inline SELECT UGId FROM user (POST /api/generate-token)
DROP PROCEDURE IF EXISTS `sp_GetUserUGId`$$
CREATE PROCEDURE `sp_GetUserUGId`(IN pUserId INT)
BEGIN
  SELECT UGId FROM user WHERE UserId = pUserId;
END$$

-- Replaces inline SELECT UserGroupId FROM users_JMS (POST /api/generate-token fallback)
DROP PROCEDURE IF EXISTS `sp_GetUserGroupIdJMS`$$
CREATE PROCEDURE `sp_GetUserGroupIdJMS`(IN pUserId INT)
BEGIN
  SELECT UserGroupId FROM users_JMS WHERE UserId = pUserId;
END$$

-- Replaces inline UPDATE user password (POST /api/update-password, legacy user)
DROP PROCEDURE IF EXISTS `sp_UpdatePasswordUser`$$
CREATE PROCEDURE `sp_UpdatePasswordUser`(IN pUserId INT, IN pHashedPassword VARCHAR(150))
BEGIN
  UPDATE user SET Password = pHashedPassword WHERE UserId = pUserId;
  SELECT ROW_COUNT() AS affected;
END$$

-- Replaces inline UPDATE users_JMS password (POST /api/update-password, JMS user)
DROP PROCEDURE IF EXISTS `sp_UpdatePasswordJMS`$$
CREATE PROCEDURE `sp_UpdatePasswordJMS`(IN pUserId INT, IN pHashedPassword VARCHAR(100))
BEGIN
  UPDATE users_JMS SET Password = pHashedPassword WHERE UserId = pUserId;
  SELECT ROW_COUNT() AS affected;
END$$

-- Replaces inline SELECT UserId FROM users_JMS WHERE Username (POST /api/jms/users)
DROP PROCEDURE IF EXISTS `sp_GetUserIdByUsernameJMS`$$
CREATE PROCEDURE `sp_GetUserIdByUsernameJMS`(IN pUsername VARCHAR(20))
BEGIN
  SELECT UserId FROM users_JMS WHERE Username = pUsername;
END$$

-- Replaces inline direct SELECT in GET /api/jms/user-groups
DROP PROCEDURE IF EXISTS `sp_GetUserGroupsJMS`$$
CREATE PROCEDURE `sp_GetUserGroupsJMS`(IN pExcludeAdmin INT)
BEGIN
  IF pExcludeAdmin = 1 THEN
    SELECT UserGroupId, User_group FROM usergroup_JMS WHERE UserGroupId <> 1 ORDER BY UserGroupId;
  ELSE
    SELECT UserGroupId, User_group FROM usergroup_JMS ORDER BY UserGroupId;
  END IF;
END$$

-- ---------------------------------------------------------------------
-- Attendance (single day read/write)
-- ---------------------------------------------------------------------

-- Replaces inline SELECT in GET /api/attendance
-- Returns is_present = day value (0 present, 1 absent), default 1 when no row.
DROP PROCEDURE IF EXISTS `sp_GetAttendanceByDate`$$
CREATE PROCEDURE `sp_GetAttendanceByDate`(
  IN pYear INT, IN pMonth INT, IN pDay INT,
  IN pDeptId INT, IN pActiveFilter VARCHAR(10), IN pSearch VARCHAR(100)
)
BEGIN
  IF pDay < 1 OR pDay > 31 THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid day';
  END IF;

  SELECT
    s.SId AS SID,
    s.Code AS CODE,
    s.FirstName AS FIRSTNAME,
    s.LastName AS SURNAME,
    s.StaffType AS StaffType,
    s.IsActive AS IsActive,
    d.DeptName AS DEPARTMENT,
    COALESCE(ELT(pDay,
      sma.d1+0, sma.d2+0, sma.d3+0, sma.d4+0, sma.d5+0, sma.d6+0, sma.d7+0, sma.d8+0,
      sma.d9+0, sma.d10+0, sma.d11+0, sma.d12+0, sma.d13+0, sma.d14+0, sma.d15+0, sma.d16+0,
      sma.d17+0, sma.d18+0, sma.d19+0, sma.d20+0, sma.d21+0, sma.d22+0, sma.d23+0, sma.d24+0,
      sma.d25+0, sma.d26+0, sma.d27+0, sma.d28+0, sma.d29+0, sma.d30+0, sma.d31+0), 1) AS is_present
  FROM staff s
  JOIN department d ON s.DeptId = d.ID
  LEFT JOIN staff_monthly_attendance sma
    ON s.SId = sma.staffid AND sma.year = pYear AND sma.month = pMonth
  WHERE
        ((pActiveFilter = 'active'   AND s.IsActive = 1)
      OR (pActiveFilter = 'inactive' AND s.IsActive = 0)
      OR (pActiveFilter NOT IN ('active','inactive')))
    AND (pDeptId IS NULL OR pDeptId = 0 OR s.DeptId = pDeptId)
    AND (pSearch IS NULL OR pSearch = ''
      OR s.FirstName LIKE CONCAT('%', pSearch, '%')
      OR s.LastName  LIKE CONCAT('%', pSearch, '%')
      OR s.Code      LIKE CONCAT('%', pSearch, '%'))
  ORDER BY s.DeptId, s.Code;
END$$

-- Replaces inline INSERT ... ON DUPLICATE KEY in POST /api/attendance and
-- PUT /api/attendance/monthly (status/value: 0 present, 1 absent).
DROP PROCEDURE IF EXISTS `sp_SaveAttendanceDay`$$
CREATE PROCEDURE `sp_SaveAttendanceDay`(
  IN pStaffId INT, IN pYear INT, IN pMonth INT, IN pDay INT, IN pStatus INT
)
BEGIN
  IF pDay < 1 OR pDay > 31 THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid day';
  END IF;
  SET @col = CONCAT('d', pDay);
  SET @sql = CONCAT(
    'INSERT INTO staff_monthly_attendance (staffid, year, month, ', @col, ') ',
    'VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE ', @col, ' = VALUES(', @col, ')');
  SET @p1 = pStaffId; SET @p2 = pYear; SET @p3 = pMonth; SET @p4 = pStatus;
  PREPARE st FROM @sql;
  EXECUTE st USING @p1, @p2, @p3, @p4;
  DEALLOCATE PREPARE st;
END$$

-- Replaces inline SELECT in GET /api/attendance/monthly (all day columns).
DROP PROCEDURE IF EXISTS `sp_GetMonthlyAttendance`$$
CREATE PROCEDURE `sp_GetMonthlyAttendance`(
  IN pYear INT, IN pMonth INT,
  IN pDeptId INT, IN pActiveFilter VARCHAR(10), IN pSearch VARCHAR(100)
)
BEGIN
  SELECT
    s.SId AS SID,
    s.Code AS CODE,
    s.FirstName AS FIRSTNAME,
    s.LastName AS SURNAME,
    s.StaffType AS StaffType,
    s.IsActive AS IsActive,
    d.DeptName AS DEPARTMENT,
    s.DeptId AS DeptId,
    COALESCE(sma.d1+0,1) AS d1, COALESCE(sma.d2+0,1) AS d2, COALESCE(sma.d3+0,1) AS d3,
    COALESCE(sma.d4+0,1) AS d4, COALESCE(sma.d5+0,1) AS d5, COALESCE(sma.d6+0,1) AS d6,
    COALESCE(sma.d7+0,1) AS d7, COALESCE(sma.d8+0,1) AS d8, COALESCE(sma.d9+0,1) AS d9,
    COALESCE(sma.d10+0,1) AS d10, COALESCE(sma.d11+0,1) AS d11, COALESCE(sma.d12+0,1) AS d12,
    COALESCE(sma.d13+0,1) AS d13, COALESCE(sma.d14+0,1) AS d14, COALESCE(sma.d15+0,1) AS d15,
    COALESCE(sma.d16+0,1) AS d16, COALESCE(sma.d17+0,1) AS d17, COALESCE(sma.d18+0,1) AS d18,
    COALESCE(sma.d19+0,1) AS d19, COALESCE(sma.d20+0,1) AS d20, COALESCE(sma.d21+0,1) AS d21,
    COALESCE(sma.d22+0,1) AS d22, COALESCE(sma.d23+0,1) AS d23, COALESCE(sma.d24+0,1) AS d24,
    COALESCE(sma.d25+0,1) AS d25, COALESCE(sma.d26+0,1) AS d26, COALESCE(sma.d27+0,1) AS d27,
    COALESCE(sma.d28+0,1) AS d28, COALESCE(sma.d29+0,1) AS d29, COALESCE(sma.d30+0,1) AS d30,
    COALESCE(sma.d31+0,1) AS d31
  FROM staff s
  JOIN department d ON s.DeptId = d.ID
  LEFT JOIN staff_monthly_attendance sma
    ON s.SId = sma.staffid AND sma.year = pYear AND sma.month = pMonth
  WHERE
        ((pActiveFilter = 'active'   AND s.IsActive = 1)
      OR (pActiveFilter = 'inactive' AND s.IsActive = 0)
      OR (pActiveFilter NOT IN ('active','inactive')))
    AND (pDeptId IS NULL OR pDeptId = 0 OR s.DeptId = pDeptId)
    AND (pSearch IS NULL OR pSearch = ''
      OR s.FirstName LIKE CONCAT('%', pSearch, '%')
      OR s.LastName  LIKE CONCAT('%', pSearch, '%')
      OR s.Code      LIKE CONCAT('%', pSearch, '%'))
  ORDER BY s.DeptId, s.Code;
END$$

-- ---------------------------------------------------------------------
-- OT / bonus (apply-ot, remove-ot, ot-days)
-- ---------------------------------------------------------------------

-- Replaces inline SELECT ot_days in GET /api/ot-days
DROP PROCEDURE IF EXISTS `sp_GetOtDays`$$
CREATE PROCEDURE `sp_GetOtDays`(IN pYear INT, IN pMonth INT)
BEGIN
  SELECT ot_days FROM staff_ot_bonus
  WHERE year = pYear AND month = pMonth AND ot_days IS NOT NULL AND ot_days <> '';
END$$

-- Replaces inline "present active staff for date" SELECT in POST /api/attendance/apply-ot
DROP PROCEDURE IF EXISTS `sp_GetPresentStaffForOt`$$
CREATE PROCEDURE `sp_GetPresentStaffForOt`(IN pYear INT, IN pMonth INT, IN pDay INT)
BEGIN
  IF pDay < 1 OR pDay > 31 THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid day';
  END IF;
  SELECT s.SId AS staffid
  FROM staff s
  INNER JOIN staff_monthly_attendance m
    ON m.staffid = s.SId AND m.year = pYear AND m.month = pMonth
  WHERE s.IsActive = 1
    AND COALESCE(ELT(pDay,
      m.d1+0, m.d2+0, m.d3+0, m.d4+0, m.d5+0, m.d6+0, m.d7+0, m.d8+0,
      m.d9+0, m.d10+0, m.d11+0, m.d12+0, m.d13+0, m.d14+0, m.d15+0, m.d16+0,
      m.d17+0, m.d18+0, m.d19+0, m.d20+0, m.d21+0, m.d22+0, m.d23+0, m.d24+0,
      m.d25+0, m.d26+0, m.d27+0, m.d28+0, m.d29+0, m.d30+0, m.d31+0), 1) = 0;
END$$

-- Replaces inline SELECT of bonus rows in apply-ot / remove-ot
DROP PROCEDURE IF EXISTS `sp_GetStaffOtBonusByMonth`$$
CREATE PROCEDURE `sp_GetStaffOtBonusByMonth`(IN pYear INT, IN pMonth INT)
BEGIN
  SELECT staffid, ot, ot_days FROM staff_ot_bonus WHERE year = pYear AND month = pMonth;
END$$

-- Replaces inline INSERT in POST /api/attendance/apply-ot
DROP PROCEDURE IF EXISTS `sp_InsertStaffOtBonusDay`$$
CREATE PROCEDURE `sp_InsertStaffOtBonusDay`(
  IN pStaffId INT, IN pYear INT, IN pMonth INT, IN pOt INT, IN pOtDays VARCHAR(255)
)
BEGIN
  INSERT INTO staff_ot_bonus (staffid, year, month, ot, ot_days)
  VALUES (pStaffId, pYear, pMonth, pOt, pOtDays);
END$$

-- Replaces inline UPDATE in apply-ot / remove-ot
DROP PROCEDURE IF EXISTS `sp_UpdateStaffOtBonusDays`$$
CREATE PROCEDURE `sp_UpdateStaffOtBonusDays`(
  IN pStaffId INT, IN pYear INT, IN pMonth INT, IN pOt INT, IN pOtDays VARCHAR(255)
)
BEGIN
  UPDATE staff_ot_bonus
     SET ot = pOt, ot_days = pOtDays
   WHERE staffid = pStaffId AND year = pYear AND month = pMonth;
END$$

-- ---------------------------------------------------------------------
-- Jobs / dashboard
-- ---------------------------------------------------------------------

-- Replaces inline "SELECT TSS_Job_No, Priority ... WHERE TSS_Job_No IN (...)".
-- pJobNos is a comma-separated list; FIND_IN_SET avoids building an IN() list.
DROP PROCEDURE IF EXISTS `sp_GetJobPrioritiesByCsv`$$
CREATE PROCEDURE `sp_GetJobPrioritiesByCsv`(IN pJobNos TEXT)
BEGIN
  SELECT TSS_Job_No, Priority
  FROM job_priority
  WHERE FIND_IN_SET(TSS_Job_No, pJobNos);
END$$

-- Replaces inline COUNT existence check in PUT /api/jms/jobs/:jobNo/job-no
DROP PROCEDURE IF EXISTS `sp_CheckJobNoExists`$$
CREATE PROCEDURE `sp_CheckJobNoExists`(IN pJobNo VARCHAR(255))
BEGIN
  SELECT COUNT(*) AS total FROM jobs WHERE TSS_Job_No = pJobNo;
END$$


-- Replaces inline SELECT to get all jobs for a specific Client_ID
-- Used to fetch job numbers ordered by TSS_Job_No
DROP PROCEDURE IF EXISTS `sp_GetJobsByClientID`$$
CREATE PROCEDURE `sp_GetJobsByClientID`(IN pClientID INT)
BEGIN
  SELECT TSS_Job_No
  FROM jobs
  WHERE Client_ID = pClientID
  ORDER BY TSS_Job_No;
END$$

-- Replaces the 5 inline UPDATEs in PUT /api/jms/jobs/:jobNo/job-no.
-- All linked tables are renamed atomically inside the procedure.
DROP PROCEDURE IF EXISTS `sp_RenameJobNoCascade`$$
CREATE PROCEDURE `sp_RenameJobNoCascade`(IN pOldJobNo VARCHAR(255), IN pNewJobNo VARCHAR(255))
BEGIN
  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;

  START TRANSACTION;
    UPDATE jobs                    SET TSS_Job_No = pNewJobNo WHERE TSS_Job_No = pOldJobNo;
    UPDATE locations               SET TSS_Job_No = pNewJobNo WHERE TSS_Job_No = pOldJobNo;
    UPDATE job_survey_date         SET TSS_Job_No = pNewJobNo WHERE TSS_Job_No = pOldJobNo;
    UPDATE job_location_multiplier SET TSS_Job_No = pNewJobNo WHERE TSS_Job_No = pOldJobNo;
    UPDATE job_priority            SET TSS_Job_No = pNewJobNo WHERE TSS_Job_No = pOldJobNo;
  COMMIT;
END$$

-- Replaces inline aggregate in GET /api/jms/dashboard/summary
DROP PROCEDURE IF EXISTS `sp_GetDashboardSummary`$$
CREATE PROCEDURE `sp_GetDashboardSummary`()
BEGIN
  SELECT
    COUNT(*) AS totalJobs,
    SUM(CASE WHEN status IS NULL OR status = '' THEN 1 ELSE 0 END) AS pendingJobs,
    SUM(CASE WHEN status = 'SUBMITTED' THEN 1 ELSE 0 END) AS submittedJobs,
    SUM(CASE WHEN status = 'IN PROGRESS' THEN 1 ELSE 0 END) AS inProgressJobs,
    SUM(CASE WHEN status = 'JOB CANCELLED' THEN 1 ELSE 0 END) AS cancelledJobs
  FROM jobs;
END$$

-- Replaces inline UPDATE in POST /api/jms/jobs/:jobNo/status
--
-- MUST maintain Sent_Date alongside Status. Sent_Date is the *only* thing
-- SP_GetReportBillingFinal keys the billing month off, so a job left
-- Status='SUBMITTED' with Sent_Date NULL can never be billed - it is invisible
-- to the Billing Report in every month, forever. This procedure originally set
-- Status alone, which is how that state got created: both UI paths that submit
-- a job (Jobs list and Dashboard status dropdowns) POST to this route.
-- Legacy SP_UpdateJobStatus / SP_UpdateAdminJobStatus always stamped Sent_Date;
-- this is that behaviour restored.
--
-- COALESCE (rather than the legacy unconditional NOW()) so re-selecting
-- SUBMITTED on an already-submitted job does not silently move it into the
-- current billing month.
DROP PROCEDURE IF EXISTS `sp_SetJobStatusDirect`$$
CREATE PROCEDURE `sp_SetJobStatusDirect`(
  IN pJobNo VARCHAR(255), IN pStatus VARCHAR(100), IN pUpdatedBy VARCHAR(80)
)
BEGIN
  IF pStatus = 'SUBMITTED' THEN
    UPDATE jobs
       SET Status       = pStatus,
           Sent_Date    = COALESCE(Sent_Date, NOW()),
           Updated_By   = pUpdatedBy,
           Updated_Date = NOW()
     WHERE TSS_Job_No = pJobNo;
  ELSE
    -- Un-submitting withdraws the job from billing, same as legacy.
    UPDATE jobs
       SET Status       = pStatus,
           Sent_Date    = NULL,
           Updated_By   = pUpdatedBy,
           Updated_Date = NOW()
     WHERE TSS_Job_No = pJobNo;
  END IF;
END$$

-- Replaces inline UPDATE in POST /api/jms/jobs/:jobNo/expected-date
DROP PROCEDURE IF EXISTS `sp_SetJobExpectedDate`$$
CREATE PROCEDURE `sp_SetJobExpectedDate`(
  IN pJobNo VARCHAR(255), IN pExpectedDate DATETIME, IN pUpdatedBy VARCHAR(80)
)
BEGIN
  UPDATE jobs
     SET Expected_Delivery_Date = pExpectedDate, Updated_By = pUpdatedBy, Updated_Date = NOW()
   WHERE TSS_Job_No = pJobNo;
END$$

-- ---------------------------------------------------------------------
-- TSS groups / job assignment helpers
-- ---------------------------------------------------------------------

-- Replaces inline SELECT in GET /api/tss/group-users
DROP PROCEDURE IF EXISTS `sp_GetGroupUsersJMS`$$
CREATE PROCEDURE `sp_GetGroupUsersJMS`()
BEGIN
  SELECT UserId, Username, UserGroupId
  FROM users_JMS
  WHERE UserGroupId = 5
  ORDER BY Username;
END$$

-- Replaces inline SELECT in GET /api/tss/user-group-assignments
DROP PROCEDURE IF EXISTS `sp_GetUserGroupAssignments`$$
CREATE PROCEDURE `sp_GetUserGroupAssignments`()
BEGIN
  SELECT gm.user_id, gm.group_id, gm.is_leader, g.group_name
  FROM tss_group_members gm
  JOIN tss_groups g ON gm.group_id = g.group_id
  WHERE gm.is_active = 1 AND g.is_active = 1;
END$$

-- Replaces inline SELECT in GET /api/tss/available-jobs
DROP PROCEDURE IF EXISTS `sp_GetAvailableJobsForAssign`$$
CREATE PROCEDURE `sp_GetAvailableJobsForAssign`()
BEGIN
  SELECT j.TSS_Job_No AS tss_job_no, j.Job_Name AS job_name, j.Job_Type AS job_type,
         j.Total_Locations AS total_locations, j.Status AS status,
         c.Client_Name AS client_name,
         DATE_FORMAT(j.Expected_Delivery_Date, '%Y-%m-%d') AS expected_delivery_date
  FROM jobs j
  LEFT JOIN clients c ON j.Client_ID = c.Client_ID
  WHERE j.Status IS NULL OR j.Status NOT IN ('SUBMITTED', 'JOB CANCELLED')
  ORDER BY j.Expected_Delivery_Date ASC;
END$$

-- Replaces inline SELECT in GET /api/tss/jobs/:jobNo/locations
DROP PROCEDURE IF EXISTS `sp_GetJobLocationsForAssign`$$
CREATE PROCEDURE `sp_GetJobLocationsForAssign`(IN pJobNo VARCHAR(255))
BEGIN
  SELECT Location_ID AS location_id, Location_Name AS location_name, IC_Type AS ic_type
  FROM locations
  WHERE TSS_Job_No = pJobNo;
END$$

-- Replaces inline membership lookup used by resolveEffectiveGroupId()
DROP PROCEDURE IF EXISTS `sp_GetEffectiveGroupId`$$
CREATE PROCEDURE `sp_GetEffectiveGroupId`(IN pUserId INT)
BEGIN
  SELECT gm.group_id
  FROM tss_group_members gm
  JOIN tss_groups g ON gm.group_id = g.group_id
  WHERE gm.user_id = pUserId AND gm.is_active = 1 AND g.is_active = 1
  LIMIT 1;
END$$

-- Replaces inline "SELECT group_name FROM tss_groups" used by resolveStaffTypeForGroup()
DROP PROCEDURE IF EXISTS `sp_GetGroupNameById`$$
CREATE PROCEDURE `sp_GetGroupNameById`(IN pGroupId INT)
BEGIN
  SELECT group_name FROM tss_groups WHERE group_id = pGroupId LIMIT 1;
END$$

-- Replaces inline group-staff query for both group-staff-present (pPresentOnly=1)
-- and group-staff-all (pPresentOnly=0).
DROP PROCEDURE IF EXISTS `sp_GetGroupStaffByDate`$$
CREATE PROCEDURE `sp_GetGroupStaffByDate`(
  IN pYear INT, IN pMonth INT, IN pDay INT, IN pStaffType INT, IN pPresentOnly INT
)
BEGIN
  IF pDay < 1 OR pDay > 31 THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid day';
  END IF;

  SELECT s.SId, s.Code, s.FirstName, s.LastName, s.StaffType,
    COALESCE(ELT(pDay,
      sma.d1+0, sma.d2+0, sma.d3+0, sma.d4+0, sma.d5+0, sma.d6+0, sma.d7+0, sma.d8+0,
      sma.d9+0, sma.d10+0, sma.d11+0, sma.d12+0, sma.d13+0, sma.d14+0, sma.d15+0, sma.d16+0,
      sma.d17+0, sma.d18+0, sma.d19+0, sma.d20+0, sma.d21+0, sma.d22+0, sma.d23+0, sma.d24+0,
      sma.d25+0, sma.d26+0, sma.d27+0, sma.d28+0, sma.d29+0, sma.d30+0, sma.d31+0), 1) AS isAbsent
  FROM staff s
  JOIN department d ON s.DeptId = d.ID
  LEFT JOIN staff_monthly_attendance sma
    ON s.SId = sma.staffid AND sma.year = pYear AND sma.month = pMonth
  WHERE s.IsActive = 1
    AND s.StaffType = pStaffType
    AND (UPPER(TRIM(d.DeptName)) IN ('TC DATA ENTRY', 'TSS DATA ENTRY') OR s.DeptId IN (3, 4))
    AND (pPresentOnly = 0
      OR COALESCE(ELT(pDay,
        sma.d1+0, sma.d2+0, sma.d3+0, sma.d4+0, sma.d5+0, sma.d6+0, sma.d7+0, sma.d8+0,
        sma.d9+0, sma.d10+0, sma.d11+0, sma.d12+0, sma.d13+0, sma.d14+0, sma.d15+0, sma.d16+0,
        sma.d17+0, sma.d18+0, sma.d19+0, sma.d20+0, sma.d21+0, sma.d22+0, sma.d23+0, sma.d24+0,
        sma.d25+0, sma.d26+0, sma.d27+0, sma.d28+0, sma.d29+0, sma.d30+0, sma.d31+0), 1) = 0)
  ORDER BY s.Code ASC;
END$$

-- Replaces inline pre-finish ownership check in PUT /api/tss/staff-job-assign/:id/finish
DROP PROCEDURE IF EXISTS `sp_GetAssignmentForFinish`$$
CREATE PROCEDURE `sp_GetAssignmentForFinish`(IN pId INT)
BEGIN
  SELECT group_id, finish_datetime
  FROM staff_job_assignments
  WHERE id = pId
  LIMIT 1;
END$$

-- ---------------------------------------------------------------------
-- Small lookups used inside PUT /api/update-staff/:code
-- ---------------------------------------------------------------------

-- Replaces inline "SELECT DeptName FROM department WHERE ID = ?"
DROP PROCEDURE IF EXISTS `sp_GetDeptNameById`$$
CREATE PROCEDURE `sp_GetDeptNameById`(IN pId INT)
BEGIN
  SELECT DeptName FROM department WHERE ID = pId;
END$$

-- Replaces inline "SELECT SId FROM staff WHERE Code = ?"
DROP PROCEDURE IF EXISTS `sp_GetStaffIdByCode`$$
CREATE PROCEDURE `sp_GetStaffIdByCode`(IN pCode VARCHAR(50))
BEGIN
  SELECT SId FROM staff WHERE Code = pCode;
END$$

-- ---------------------------------------------------------------------
-- Salary staging (PUT /api/update-salaries) — replaces inline TRUNCATE
-- and bulk INSERT into updatedsalrecords. The endpoint now calls these
-- inside its transaction, then CALL sp_UpdateStaffSalary.
-- ---------------------------------------------------------------------

DROP PROCEDURE IF EXISTS `sp_TruncateUpdatedSalRecords`$$
CREATE PROCEDURE `sp_TruncateUpdatedSalRecords`()
BEGIN
  TRUNCATE TABLE updatedsalrecords;
END$$

-- One row per call (preserves the exact column/casting behaviour of the
-- previous parameterised bulk insert; columns match the original 5).
DROP PROCEDURE IF EXISTS `sp_InsertUpdatedSalRecord`$$
CREATE PROCEDURE `sp_InsertUpdatedSalRecord`(
  IN pSalId INT, IN pStaffId INT, IN pSalary VARCHAR(256), IN pPf_ESIon INT, IN pTDS INT
)
BEGIN
  INSERT INTO updatedsalrecords (SalId, StaffId, Salary, Pf_ESIon, TDS)
  VALUES (pSalId, pStaffId, pSalary, pPf_ESIon, pTDS);
END$$

-- ---------------------------------------------------------------------
-- "Returning" wrappers — these wrap existing OUT-parameter procedures so
-- the backend can issue a single CALL and read the returned value from a
-- result set, instead of running a multi-statement "CALL ...; SELECT @x".
-- The underlying procedures (sp_AddStaff, sp_UpdateStaffByCode,
-- SP_InsertHoliday, SP_Insert_Update_User) are unchanged.
-- ---------------------------------------------------------------------

-- Wraps sp_AddStaff (POST /api/submit-form). Returns StaffId.
DROP PROCEDURE IF EXISTS `sp_AddStaffReturning`$$
CREATE PROCEDURE `sp_AddStaffReturning`(
  IN pFirstName VARCHAR(100), IN pLastName VARCHAR(100), IN pGuardian VARCHAR(200),
  IN pAddress VARCHAR(500), IN pPrimaryPhone VARCHAR(20), IN pSecondaryPhone VARCHAR(20),
  IN pStaffType INT, IN pDeptId INT, IN pCreatedBy INT, IN pModifiedBy INT,
  IN pAcctNo VARCHAR(50), IN pBankName VARCHAR(500), IN pBranch VARCHAR(200),
  IN pIFSC VARCHAR(100), IN pAadhar VARCHAR(50), IN pStartedDate DATE, IN pOtherInfo VARCHAR(500)
)
BEGIN
  DECLARE vSId INT DEFAULT NULL;
  CALL sp_AddStaff(pFirstName, pLastName, pGuardian, pAddress, pPrimaryPhone, pSecondaryPhone,
    pStaffType, pDeptId, pCreatedBy, pModifiedBy, pAcctNo, pBankName, pBranch, pIFSC, pAadhar,
    pStartedDate, pOtherInfo, vSId);
  SELECT vSId AS StaffId;
END$$

-- Wraps sp_UpdateStaffByCode (PUT /api/update-staff/:code). Returns pSuccess.
DROP PROCEDURE IF EXISTS `sp_UpdateStaffByCodeReturning`$$
CREATE PROCEDURE `sp_UpdateStaffByCodeReturning`(
  IN pCode VARCHAR(50), IN pFirstName VARCHAR(100), IN pLastName VARCHAR(100), IN pGuardian VARCHAR(200),
  IN pAddress VARCHAR(500), IN pPrimaryPhone VARCHAR(20), IN pSecondaryPhone VARCHAR(20),
  IN pStaffType INT, IN pIsActive INT, IN pModifiedBy INT, IN pDeptId INT, IN pDeptName VARCHAR(50),
  IN pAcctNo VARCHAR(50), IN pBankName VARCHAR(500), IN pBranch VARCHAR(200), IN pIFSC VARCHAR(100),
  IN pAadhar VARCHAR(50), IN pStartedDate DATE, IN pTerminatedDate DATE, IN ptReason VARCHAR(500),
  IN pOtherInfo VARCHAR(500)
)
BEGIN
  DECLARE vSuccess INT DEFAULT NULL;
  CALL sp_UpdateStaffByCode(pCode, pFirstName, pLastName, pGuardian, pAddress, pPrimaryPhone,
    pSecondaryPhone, pStaffType, pIsActive, pModifiedBy, pDeptId, pDeptName, pAcctNo, pBankName,
    pBranch, pIFSC, pAadhar, pStartedDate, pTerminatedDate, ptReason, pOtherInfo, vSuccess);
  SELECT vSuccess AS pSuccess;
END$$

-- Wraps SP_InsertHoliday (POST /api/jms/holidays). Returns holidayId.
DROP PROCEDURE IF EXISTS `sp_InsertHolidayReturning`$$
CREATE PROCEDURE `sp_InsertHolidayReturning`(IN pHDate DATETIME, IN pHoliday VARCHAR(80))
BEGIN
  DECLARE vHid INT DEFAULT NULL;
  CALL SP_InsertHoliday(pHDate, pHoliday, vHid);
  SELECT vHid AS holidayId;
END$$

-- Wraps SP_Insert_Update_User (POST/PUT /api/jms/users). pFlag: 1=add, 2=update.
-- Returns result (-1 if username already exists on add).
DROP PROCEDURE IF EXISTS `sp_UpsertUserJMS`$$
CREATE PROCEDURE `sp_UpsertUserJMS`(
  IN pUsername VARCHAR(30), IN pPassword VARCHAR(100), IN pUserGroupId INT,
  IN pClientGroup VARCHAR(50), IN pCreatedBy INT, IN pUpdatedBy INT, IN pFlag INT
)
BEGIN
  DECLARE vRet INT DEFAULT 0;
  CALL SP_Insert_Update_User(pUsername, pPassword, pUserGroupId, pClientGroup, pCreatedBy, pUpdatedBy, pFlag, vRet);
  SELECT vRet AS result;
END$$

-- ---------------------------------------------------------------------
-- Reports — bugfix redefinition of a legacy (pre-existing) procedure
-- ---------------------------------------------------------------------

-- SP_GetTssNoforReport backs GET /api/jms/reports/tss-jobs (the job dropdown
-- on the Job Multipliers page).
--
-- This must return EXACTLY the set of jobs SP_GetReportBillingFinal can show
-- for the same client/month/year. Anything listed here but not billable is a
-- job an operator can enter multipliers against and then never find on the
-- Billing Report.
--
-- An earlier revision loosened this to `Status='SUBMITTED' AND (Sent_Date IS
-- NULL OR month/year matches)` to work around jobs that were stuck
-- Status='SUBMITTED' with Sent_Date NULL. That broke both halves of the
-- contract: those jobs then appeared under *every* month/year (nothing to
-- filter on), and they still could not be billed, because
-- SP_GetReportBillingFinal keys strictly on MONTH/YEAR(Sent_Date).
--
-- The NULL Sent_Date state is now fixed at the source instead - see
-- sp_SetJobStatusDirect above and SP_UpdateJob - so this can go back to
-- matching the billing report exactly.
--
-- Differences from the legacy DB version, both behaviour-preserving:
--   * EXISTS instead of comma-joining job_survey_date and locations, so the
--     row count cannot multiply out.
--   * NOT EXISTS instead of NOT IN, which sidesteps the SQL NULL trap - one
--     job_location_multiplier row with TSS_Job_No NULL makes `NOT IN` return
--     UNKNOWN for every row and the "No" branch silently return nothing.
DROP PROCEDURE IF EXISTS `SP_GetTssNoforReport`$$
CREATE PROCEDURE `SP_GetTssNoforReport`(
  IN pClient_Name VARCHAR(30), IN palljobs VARCHAR(30), IN pmonth INT, IN pyear INT
)
BEGIN
  SELECT DISTINCT j.TSS_Job_No
    FROM jobs j
   WHERE j.Client_ID = pClient_Name
     AND j.Sent_Date IS NOT NULL
     AND MONTH(j.Sent_Date) = pmonth
     AND YEAR(j.Sent_Date)  = pyear
     -- billing needs survey timings to derive hours; multipliers need locations
     AND EXISTS (SELECT 1 FROM job_survey_date sd WHERE sd.TSS_Job_No = j.TSS_Job_No)
     AND EXISTS (SELECT 1 FROM locations       l  WHERE l.TSS_Job_No  = j.TSS_Job_No)
     -- palljobs='No' => only jobs with no multipliers entered yet
     AND (palljobs = 'Yes'
          OR NOT EXISTS (SELECT 1 FROM job_location_multiplier m
                          WHERE m.TSS_Job_No = j.TSS_Job_No))
   ORDER BY j.TSS_Job_No;
END$$

DELIMITER ;

-- =====================================================================
-- End of file
-- =====================================================================
