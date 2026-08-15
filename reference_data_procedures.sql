-- =====================================================================
-- TCS / Traffic JMS - Reference data maintenance procedures
-- =====================================================================
-- Backs the three "Manage Jobs" admin screens: Clients, Job Types and
-- Location (IC) Types. Kept in its own file rather than appended to
-- stored_procedures.sql so it can be applied independently.
--
-- Apply with:
--   mysql -u <user> -p <database> < backend/reference_data_procedures.sql
--
-- Must be applied to EVERY environment (dev, test, prod) - there is no
-- migration runner in this project.
--
-- ---------------------------------------------------------------------
-- Scope: ADD and UPDATE only
-- ---------------------------------------------------------------------
-- There is deliberately no delete. Nothing in the schema prevents removing
-- a row that live jobs still reference, so a delete would silently orphan
-- production data. Add one only alongside a usage check.
--
-- ---------------------------------------------------------------------
-- Two schema facts drive the design
-- ---------------------------------------------------------------------
--  1. None of the three tables has AUTO_INCREMENT, and job_types/ic_types
--     have no primary key at all, so each ADD derives its id from
--     MAX(id)+1. That is racy under real concurrency; it is acceptable
--     only because these are low-volume admin screens. If these tables
--     ever gain AUTO_INCREMENT, drop the MAX(id) lines and the vId var.
--
--  2. jobs.Job_Type and locations.IC_Type store the type's TEXT, not its
--     id. A rename must therefore be pushed into those tables in the same
--     transaction, or every existing row keeps a label that no longer
--     exists in the type list. The UPDATE procedures below do that and
--     report how many rows they retagged.
--
-- Duplicate names raise SQLSTATE '45000'; index.js maps that to HTTP 409.
-- =====================================================================

DELIMITER $$

-- ---------------------------------------------------------------------
-- Clients
-- ---------------------------------------------------------------------

-- Only Client_Name is required. Every other column is COALESCEd to '' or 0
-- so the insert succeeds whether or not the NOT NULL constraints on the
-- remaining columns have been relaxed on a given environment.
DROP PROCEDURE IF EXISTS `SP_AddClient`$$
CREATE PROCEDURE `SP_AddClient`(
  IN pClientName VARCHAR(50), IN pContactPerson VARCHAR(50), IN pEmail VARCHAR(50),
  IN pContactNo INT, IN pAddress VARCHAR(50), IN pCity VARCHAR(50),
  IN pState VARCHAR(50), IN pPostal INT, IN pCountry VARCHAR(50)
)
BEGIN
  DECLARE vId INT;

  IF EXISTS (SELECT 1 FROM clients WHERE Client_Name = pClientName) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A client with that name already exists';
  END IF;

  SELECT IFNULL(MAX(Client_ID), 0) + 1 INTO vId FROM clients;

  INSERT INTO clients (
    Client_ID, Client_Name, Company_ID, Address, City, State, Postal, Country,
    ABNumber, Contact_Person_Name, Fax, EMail, Contact_No1
  ) VALUES (
    vId, pClientName, 0,
    COALESCE(pAddress, ''), COALESCE(pCity, ''), COALESCE(pState, ''),
    COALESCE(pPostal, 0), COALESCE(pCountry, ''), 0,
    COALESCE(pContactPerson, ''), 0, COALESCE(pEmail, ''), COALESCE(pContactNo, 0)
  );

  SELECT vId AS Client_ID;
END$$

-- Jobs join clients on Client_ID, which never changes here, so a client
-- rename needs no cascade.
DROP PROCEDURE IF EXISTS `SP_UpdateClient`$$
CREATE PROCEDURE `SP_UpdateClient`(
  IN pClientId INT, IN pClientName VARCHAR(50), IN pContactPerson VARCHAR(50),
  IN pEmail VARCHAR(50), IN pContactNo INT, IN pAddress VARCHAR(50),
  IN pCity VARCHAR(50), IN pState VARCHAR(50), IN pPostal INT, IN pCountry VARCHAR(50)
)
BEGIN
  IF NOT EXISTS (SELECT 1 FROM clients WHERE Client_ID = pClientId) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Client not found';
  END IF;

  IF EXISTS (SELECT 1 FROM clients WHERE Client_Name = pClientName AND Client_ID <> pClientId) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A client with that name already exists';
  END IF;

  -- Blank/zero means "not supplied", so the existing value is kept rather
  -- than overwritten. The Manage Clients screen submits the name only, and
  -- without this an edit there would wipe the contact and address columns of
  -- every client it touched. The trade-off is that these fields cannot be
  -- cleared through this procedure - only changed.
  UPDATE clients
     SET Client_Name         = pClientName,
         Contact_Person_Name = COALESCE(NULLIF(pContactPerson, ''), Contact_Person_Name),
         EMail               = COALESCE(NULLIF(pEmail, ''), EMail),
         Contact_No1         = COALESCE(NULLIF(pContactNo, 0), Contact_No1),
         Address             = COALESCE(NULLIF(pAddress, ''), Address),
         City                = COALESCE(NULLIF(pCity, ''), City),
         State               = COALESCE(NULLIF(pState, ''), State),
         Postal              = COALESCE(NULLIF(pPostal, 0), Postal),
         Country             = COALESCE(NULLIF(pCountry, ''), Country)
   WHERE Client_ID = pClientId;
END$$

-- ---------------------------------------------------------------------
-- Job types
-- ---------------------------------------------------------------------

DROP PROCEDURE IF EXISTS `SP_AddJobType`$$
CREATE PROCEDURE `SP_AddJobType`(IN pJobType VARCHAR(50), IN pJobDesc VARCHAR(50))
BEGIN
  DECLARE vId INT;

  IF EXISTS (SELECT 1 FROM job_types WHERE Job_Type = pJobType) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'That job type already exists';
  END IF;

  SELECT IFNULL(MAX(Job_Type_ID), 0) + 1 INTO vId FROM job_types;

  INSERT INTO job_types (Job_Type_ID, Job_Type, Job_Desc)
  VALUES (vId, pJobType, COALESCE(pJobDesc, ''));

  SELECT vId AS Job_Type_ID;
END$$

-- Renaming cascades into jobs.Job_Type, which holds the text rather than
-- the id. Without the second UPDATE every existing job keeps the old label.
DROP PROCEDURE IF EXISTS `SP_UpdateJobType`$$
CREATE PROCEDURE `SP_UpdateJobType`(
  IN pJobTypeId INT, IN pJobType VARCHAR(50), IN pJobDesc VARCHAR(50)
)
BEGIN
  DECLARE vOld VARCHAR(50);
  DECLARE vRetagged INT DEFAULT 0;

  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;

  SELECT Job_Type INTO vOld FROM job_types WHERE Job_Type_ID = pJobTypeId;

  IF vOld IS NULL THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Job type not found';
  END IF;

  IF EXISTS (SELECT 1 FROM job_types WHERE Job_Type = pJobType AND Job_Type_ID <> pJobTypeId) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'That job type already exists';
  END IF;

  START TRANSACTION;
    UPDATE job_types
       SET Job_Type = pJobType, Job_Desc = COALESCE(pJobDesc, '')
     WHERE Job_Type_ID = pJobTypeId;

    IF vOld <> pJobType THEN
      UPDATE jobs SET Job_Type = pJobType WHERE Job_Type = vOld;
      SET vRetagged = ROW_COUNT();
    END IF;
  COMMIT;

  SELECT vRetagged AS JobsRetagged;
END$$

-- ---------------------------------------------------------------------
-- Location (IC) types
-- ---------------------------------------------------------------------

DROP PROCEDURE IF EXISTS `SP_AddLocationType`$$
CREATE PROCEDURE `SP_AddLocationType`(IN pICType VARCHAR(50))
BEGIN
  DECLARE vId INT;

  IF EXISTS (SELECT 1 FROM ic_types WHERE IC_Type = pICType) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'That location type already exists';
  END IF;

  SELECT IFNULL(MAX(IC_Type_ID), 0) + 1 INTO vId FROM ic_types;

  INSERT INTO ic_types (IC_Type_ID, IC_Type) VALUES (vId, pICType);

  SELECT vId AS IC_Type_ID;
END$$

-- Same cascade as job types: locations.IC_Type stores the text, not the id.
DROP PROCEDURE IF EXISTS `SP_UpdateLocationType`$$
CREATE PROCEDURE `SP_UpdateLocationType`(IN pICTypeId INT, IN pICType VARCHAR(50))
BEGIN
  DECLARE vOld VARCHAR(50);
  DECLARE vRetagged INT DEFAULT 0;

  DECLARE EXIT HANDLER FOR SQLEXCEPTION
  BEGIN
    ROLLBACK;
    RESIGNAL;
  END;

  SELECT IC_Type INTO vOld FROM ic_types WHERE IC_Type_ID = pICTypeId;

  IF vOld IS NULL THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Location type not found';
  END IF;

  IF EXISTS (SELECT 1 FROM ic_types WHERE IC_Type = pICType AND IC_Type_ID <> pICTypeId) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'That location type already exists';
  END IF;

  START TRANSACTION;
    UPDATE ic_types SET IC_Type = pICType WHERE IC_Type_ID = pICTypeId;

    IF vOld <> pICType THEN
      UPDATE locations SET IC_Type = pICType WHERE IC_Type = vOld;
      SET vRetagged = ROW_COUNT();
    END IF;
  COMMIT;

  SELECT vRetagged AS LocationsRetagged;
END$$

DELIMITER ;

-- =====================================================================
-- End of file
-- =====================================================================
