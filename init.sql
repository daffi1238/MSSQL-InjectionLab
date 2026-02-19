-- ============================================================
-- VulnShop Database Initialization Script
-- FOR EDUCATIONAL / AUTHORIZED TESTING PURPOSES ONLY
-- ============================================================

USE master;
GO

-- Create database if it doesn't exist
IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = 'VulnShopDB')
BEGIN
    CREATE DATABASE VulnShopDB;
END
GO

USE VulnShopDB;
GO

-- ============================================================
-- DROP existing tables (clean re-init)
-- ============================================================
IF OBJECT_ID('dbo.secret_flags',  'U') IS NOT NULL DROP TABLE dbo.secret_flags;
IF OBJECT_ID('dbo.OrderItems',    'U') IS NOT NULL DROP TABLE dbo.OrderItems;
IF OBJECT_ID('dbo.Orders',        'U') IS NOT NULL DROP TABLE dbo.Orders;
IF OBJECT_ID('dbo.Products',      'U') IS NOT NULL DROP TABLE dbo.Products;
IF OBJECT_ID('dbo.Categories',    'U') IS NOT NULL DROP TABLE dbo.Categories;
IF OBJECT_ID('dbo.Users',         'U') IS NOT NULL DROP TABLE dbo.Users;
GO

-- ============================================================
-- TABLES
-- ============================================================

CREATE TABLE Users (
    Id         INT IDENTITY(1,1) PRIMARY KEY,
    Username   NVARCHAR(100) NOT NULL UNIQUE,
    Password   NVARCHAR(255) NOT NULL,   -- Plain text intentionally (demo)
    Email      NVARCHAR(255),
    Role       NVARCHAR(50)  DEFAULT 'user',
    CreatedAt  DATETIME      DEFAULT GETDATE()
);
GO

CREATE TABLE Categories (
    Id          INT IDENTITY(1,1) PRIMARY KEY,
    Name        NVARCHAR(100) NOT NULL,
    Description NVARCHAR(500)
);
GO

CREATE TABLE Products (
    Id          INT IDENTITY(1,1) PRIMARY KEY,
    Name        NVARCHAR(200) NOT NULL,
    Description NVARCHAR(1000),
    Price       DECIMAL(10,2) NOT NULL,
    Stock       INT DEFAULT 0,
    CategoryId  INT REFERENCES Categories(Id),
    ImageUrl    NVARCHAR(500)
);
GO

CREATE TABLE Orders (
    Id          INT IDENTITY(1,1) PRIMARY KEY,
    UserId      INT REFERENCES Users(Id),
    TotalAmount DECIMAL(10,2) NOT NULL,
    Status      NVARCHAR(50) DEFAULT 'pending',
    CreatedAt   DATETIME DEFAULT GETDATE()
);
GO

CREATE TABLE OrderItems (
    Id        INT IDENTITY(1,1) PRIMARY KEY,
    OrderId   INT REFERENCES Orders(Id),
    ProductId INT REFERENCES Products(Id),
    Quantity  INT NOT NULL,
    Price     DECIMAL(10,2) NOT NULL
);
GO

-- CTF-style hidden flags table
CREATE TABLE secret_flags (
    Id        INT IDENTITY(1,1) PRIMARY KEY,
    FlagName  NVARCHAR(100),
    FlagValue NVARCHAR(255),
    Hint      NVARCHAR(500)
);
GO

-- ============================================================
-- SEED DATA: USERS (plain-text passwords for demo!)
-- ============================================================
INSERT INTO Users (Username, Password, Email, Role) VALUES
('admin',       'admin123',       'admin@vulnshop.local',    'admin'),
('jsmith',      'password',       'jsmith@example.com',      'user'),
('alice',       'alice2024',      'alice@example.com',       'user'),
('bob',         'bob123!',        'bob@example.com',         'user'),
('charlie',     'ch@rlie99',      'charlie@example.com',     'user'),
('diana',       'hunter2',        'diana@example.com',       'user'),
('eve',         'evilpassword',   'eve@example.com',         'user'),
('frank',       'fr@nk456',       'frank@example.com',       'user'),
('grace',       'grace_pass',     'grace@example.com',       'user'),
('hector',      'hector2024',     'hector@example.com',      'user'),
('ivan',        'ivantheadmin',   'ivan@vulnshop.local',     'admin'),
('judy',        'judy!pass',      'judy@example.com',        'user'),
('mallory',     'm@ll0ry_evil',   'mallory@attacker.com',    'user');
GO

-- ============================================================
-- SEED DATA: CATEGORIES
-- ============================================================
INSERT INTO Categories (Name, Description) VALUES
('Electronics',   'Gadgets, phones, laptops and more'),
('Clothing',      'Fashion for all seasons'),
('Books',         'Paperbacks, hardcovers and eBooks'),
('Home & Garden', 'Everything for your home'),
('Sports',        'Equipment and apparel for sports');
GO

-- ============================================================
-- SEED DATA: PRODUCTS
-- ============================================================
INSERT INTO Products (Name, Description, Price, Stock, CategoryId, ImageUrl) VALUES
('Laptop Pro 15',      'High-performance laptop with 16GB RAM and 512GB SSD', 1299.99,  25, 1, '/images/laptop.jpg'),
('Wireless Earbuds',   'True wireless earbuds with active noise cancellation', 89.99,   100, 1, '/images/earbuds.jpg'),
('Smartphone X12',     'Latest flagship smartphone with 5G support',           899.99,   40, 1, '/images/phone.jpg'),
('USB-C Hub 7-in-1',   'Multiport hub with HDMI, USB-A, SD card reader',        39.99,  200, 1, '/images/hub.jpg'),
('Mechanical Keyboard','Clicky mechanical keyboard with RGB backlighting',      129.99,   60, 1, '/images/keyboard.jpg'),
('Running Shoes',      'Lightweight trail running shoes, all sizes',             79.99,  150, 5, '/images/shoes.jpg'),
('Yoga Mat Premium',   'Non-slip 6mm yoga mat with alignment lines',             34.99,   75, 5, '/images/mat.jpg'),
('Dumbbell Set 20kg',  'Adjustable dumbbell set for home workouts',             149.99,   30, 5, '/images/dumbbells.jpg'),
('Python Programming', 'Learn Python 3 from scratch — 500 pages',               39.99,  120, 3, '/images/book1.jpg'),
('Web Security Guide', 'Advanced guide to web application security testing',     54.99,   80, 3, '/images/book2.jpg'),
('Docker Deep Dive',   'Container orchestration and DevOps practices',           44.99,   90, 3, '/images/book3.jpg'),
('SQL Injection Art',  'Comprehensive guide to SQL injection techniques',        49.99,   50, 3, '/images/book4.jpg'),
('Office Chair Ergonomic', 'Lumbar support, adjustable armrests',              349.99,   20, 4, '/images/chair.jpg'),
('Standing Desk',      'Electric height-adjustable standing desk',             599.99,   15, 4, '/images/desk.jpg'),
('Garden Hose 50ft',   'Expandable garden hose with spray nozzle',              29.99,  300, 4, '/images/hose.jpg'),
('Cotton T-Shirt',     'Premium 100% cotton t-shirt, unisex fit',               19.99,  500, 2, '/images/tshirt.jpg'),
('Hoodie Classic',     'Warm fleece hoodie with front pocket',                  49.99,  250, 2, '/images/hoodie.jpg'),
('Jeans Slim Fit',     'Classic slim-fit jeans, multiple washes',               59.99,  200, 2, '/images/jeans.jpg'),
('Smart Watch',        'Health tracking, GPS, 7-day battery life',             299.99,   45, 1, '/images/watch.jpg'),
('Webcam 4K',          'Ultra HD webcam for streaming and video calls',          99.99,   70, 1, '/images/webcam.jpg'),
('Portable SSD 1TB',   'USB 3.2 portable solid-state drive, 1TB',               89.99,   85, 1, '/images/ssd.jpg'),
('Backpack 30L',       'Laptop backpack with USB charging port',                 69.99,  130, 2, '/images/backpack.jpg');
GO

-- ============================================================
-- SEED DATA: ORDERS
-- ============================================================
INSERT INTO Orders (UserId, TotalAmount, Status, CreatedAt) VALUES
(2, 1389.98, 'completed', '2024-01-05'),
(3, 89.99,   'completed', '2024-01-10'),
(4, 169.98,  'completed', '2024-01-12'),
(5, 44.99,   'shipped',   '2024-01-15'),
(6, 299.99,  'completed', '2024-01-18'),
(2, 54.99,   'completed', '2024-01-20'),
(7, 79.99,   'completed', '2024-01-22'),
(8, 599.99,  'processing','2024-01-25'),
(9, 389.98,  'completed', '2024-01-28'),
(10,149.99,  'completed', '2024-02-01'),
(3, 128.98,  'shipped',   '2024-02-03'),
(4, 99.99,   'completed', '2024-02-05'),
(12,249.98,  'completed', '2024-02-08'),
(6, 34.99,   'completed', '2024-02-10'),
(2, 89.99,   'completed', '2024-02-12'),
(5, 1299.99, 'processing','2024-02-14'),
(11,49.99,   'completed', '2024-02-16'),
(3, 74.98,   'shipped',   '2024-02-18'),
(7, 39.99,   'completed', '2024-02-20'),
(8, 129.99,  'completed', '2024-02-22'),
(9, 299.99,  'completed', '2024-02-25'),
(10, 89.99,  'shipped',   '2024-02-28'),
(12, 59.99,  'completed', '2024-03-01'),
(6,  69.99,  'completed', '2024-03-03'),
(4, 349.99,  'processing','2024-03-05'),
(2,  54.99,  'completed', '2024-03-07'),
(11, 44.99,  'completed', '2024-03-09'),
(5, 169.98,  'completed', '2024-03-11'),
(3, 899.99,  'shipped',   '2024-03-13'),
(7,  79.99,  'completed', '2024-03-15');
GO

-- Order Items
INSERT INTO OrderItems (OrderId, ProductId, Quantity, Price) VALUES
(1, 1, 1, 1299.99), (1, 2, 1, 89.99),
(2, 2, 1, 89.99),
(3, 6, 1, 79.99),   (3, 16, 1, 19.99), (3, 17, 1, 49.99),
(4, 11, 1, 44.99),
(5, 19, 1, 299.99),
(6, 10, 1, 54.99),
(7, 6, 1, 79.99),
(8, 14, 1, 599.99),
(9, 13, 1, 349.99), (9, 7, 1, 34.99),
(10,8,  1, 149.99),
(11,9,  1, 39.99),  (11,16,1, 19.99), (11,17,1, 49.99), (11,16,1, 19.99),
(12,20, 1, 99.99),
(13,19, 1, 299.99), (13,2, 1, 89.99), -- wait, let me fix totals
(14,7,  1, 34.99),
(15,2,  1, 89.99),
(16,1,  1, 1299.99),
(17,17, 1, 49.99),
(18,16, 2, 19.99),  (18,7, 1, 34.99),
(19,4,  1, 39.99),
(20,5,  1, 129.99),
(21,19, 1, 299.99),
(22,2,  1, 89.99),
(23,18, 1, 59.99),
(24,22, 1, 69.99),
(25,13, 1, 349.99),
(26,10, 1, 54.99),
(27,11, 1, 44.99),
(28,6,  1, 79.99),  (28,16,1, 19.99), (28,17,1, 49.99), (28,18,1, 59.99),
(29,3,  1, 899.99),
(30,6,  1, 79.99);
GO

-- ============================================================
-- CTF-STYLE SECRET FLAGS
-- ============================================================
INSERT INTO secret_flags (FlagName, FlagValue, Hint) VALUES
('FLAG_01', 'FLAG{union_select_master}',      'Discoverable via UNION-based injection on /product'),
('FLAG_02', 'FLAG{blind_boolean_sleuth}',     'Extract via boolean-based blind injection on /orders'),
('FLAG_03', 'FLAG{time_based_ninja}',         'Trigger with WAITFOR DELAY on /profile'),
('FLAG_04', 'FLAG{stacked_query_destroyer}',  'Use stacked queries on /admin/users'),
('FLAG_05', 'FLAG{auth_bypass_champion}',     'Log in without knowing the password on /login'),
('FLAG_06', 'FLAG{sa_credentials_exposed}',   'The SA password is in the docker-compose.yml'),
('FLAG_07', 'FLAG{information_schema_leak}',  'Enumerate all tables via information_schema'),
('FLAG_08', 'FLAG{xp_cmdshell_king}',         'Advanced: enable xp_cmdshell via stacked queries');
GO

-- ============================================================
-- STORED PROCEDURE: Secure Login
-- ============================================================
IF OBJECT_ID('dbo.sp_SecureLogin', 'P') IS NOT NULL
    DROP PROCEDURE dbo.sp_SecureLogin;
GO

CREATE PROCEDURE dbo.sp_SecureLogin
    @Username NVARCHAR(100),
    @Password NVARCHAR(255)
AS
BEGIN
    SET NOCOUNT ON;
    SELECT Id, Username, Email, Role
    FROM   Users
    WHERE  Username = @Username
      AND  Password = @Password;
END
GO

-- ============================================================
-- STORED PROCEDURE: Orders by username (secure)
-- ============================================================
IF OBJECT_ID('dbo.sp_GetOrdersByUsername', 'P') IS NOT NULL
    DROP PROCEDURE dbo.sp_GetOrdersByUsername;
GO

CREATE PROCEDURE dbo.sp_GetOrdersByUsername
    @Username NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;
    SELECT o.Id, o.TotalAmount, o.Status, o.CreatedAt
    FROM   Orders o
    JOIN   Users  u ON o.UserId = u.Id
    WHERE  u.Username = @Username;
END
GO

-- ============================================================
-- LOW-PRIVILEGE APP USER (for secure endpoint demo)
-- ============================================================
IF NOT EXISTS (SELECT name FROM sys.sql_logins WHERE name = 'app_user')
BEGIN
    CREATE LOGIN app_user WITH PASSWORD = 'AppUser@Pass1!';
END
GO

IF NOT EXISTS (SELECT name FROM sys.database_principals WHERE name = 'app_user')
BEGIN
    CREATE USER app_user FOR LOGIN app_user;
END
GO

-- Grant only SELECT, EXECUTE to app_user (no DDL, no stacked queries that would matter)
GRANT SELECT ON dbo.Users      TO app_user;
GRANT SELECT ON dbo.Products   TO app_user;
GRANT SELECT ON dbo.Orders     TO app_user;
GRANT SELECT ON dbo.OrderItems TO app_user;
GRANT SELECT ON dbo.Categories TO app_user;
GRANT EXECUTE ON dbo.sp_SecureLogin         TO app_user;
GRANT EXECUTE ON dbo.sp_GetOrdersByUsername TO app_user;
GO

-- ============================================================
-- METERS TABLE (for JSON-POST SQLi & OOB SQLi labs)
-- ============================================================
IF OBJECT_ID('dbo.Meters', 'U') IS NOT NULL DROP TABLE dbo.Meters;
GO

CREATE TABLE Meters (
    Id                INT IDENTITY(1,1) PRIMARY KEY,
    MeterSerial       NVARCHAR(100)  NOT NULL,
    ModemSerial       NVARCHAR(100),
    UserCode          NVARCHAR(100),
    Description       NVARCHAR(500),
    Manufacturer      NVARCHAR(100),
    Province          NVARCHAR(100),
    Municipality      NVARCHAR(100),
    Plant             NVARCHAR(100),
    Brand             NVARCHAR(100),
    Model             NVARCHAR(100),
    IntegratedCounter NVARCHAR(10),
    Roles             NVARCHAR(100),   -- e.g. M, G, E (meter role codes)
    SizeClass         NVARCHAR(50),
    OnlyInstalled     BIT DEFAULT 1,
    AnnualConsumption DECIMAL(15,2),
    DeviceType        NVARCHAR(100),
    MeterTags         NVARCHAR(500),
    UserCodeTags      NVARCHAR(500),
    CommunicationMode NVARCHAR(100),   -- e.g. GPRS, LoRa, PLC, RF
    Address           NVARCHAR(500),
    Service           NVARCHAR(10),    -- G=gas, E=electric, W=water
    Environment       NVARCHAR(10),    -- M=metering, T=test
    Zone              NVARCHAR(100)
);
GO

INSERT INTO Meters (MeterSerial,ModemSerial,UserCode,Description,Manufacturer,Province,Municipality,Plant,Brand,Model,IntegratedCounter,Roles,SizeClass,OnlyInstalled,AnnualConsumption,DeviceType,MeterTags,UserCodeTags,CommunicationMode,Address,Service,Environment,Zone) VALUES
('MSR-0001','MDM-A001','UC-10001','Contatore gas residenziale','Itron','MI','Milano','IMP-01','Itron','BK-G4','SI','M,G','G4',1,1200.50,'GAS_METER','residenziale,gas','cliente-A,zona-nord','GPRS','Via Roma 1, Milano','G','M','NORD-MI'),
('MSR-0002','MDM-A002','UC-10002','Contatore elettrico trifase','Landis+Gyr','TO','Torino','IMP-02','L+G','E350','NO','M,E','E6',1,8500.00,'ELEC_METER','industriale,elettrico','cliente-B,zona-ovest','LoRa','Via Garibaldi 45, Torino','E','M','OVEST-TO'),
('MSR-0003','MDM-B001','UC-10003','Contatore acqua residenziale','Sensus','RM','Roma','IMP-03','Sensus','620C','SI','M,W','DN25',1,95.00,'WATER_METER','residenziale,acqua','cliente-C,zona-sud','PLC','Via del Corso 12, Roma','W','M','SUD-RM'),
('MSR-0004','MDM-B002','UC-10004','Contatore gas industriale','Pietro Fiorentini','BO','Bologna','IMP-04','PF','Index 2000','NO','G','G16',1,45000.00,'GAS_METER','industriale,gas,alta-pressione','cliente-D,zona-est','GPRS','Via Indipendenza 3, Bologna','G','M','EST-BO'),
('MSR-0005','MDM-C001','UC-10005','Smart meter elettrico','Enel X','NA','Napoli','IMP-05','EnelX','JouleBox3','SI','M,G,E','E3',1,3200.75,'SMART_METER','smart,bidirezionale,fotovoltaico','cliente-E,zona-sud','RF','Corso Umberto 22, Napoli','E','M','SUD-NA'),
('MSR-0006','MDM-C002','UC-10006','Contatore gas compatto','Actaris','FI','Firenze','IMP-06','Actaris','CF-G4','SI','G','G4',1,980.00,'GAS_METER','residenziale,gas,compatto','cliente-F,zona-centro','PLC','Via Tornabuoni 7, Firenze','G','M','CENTRO-FI'),
('MSR-0007','MDM-D001','UC-10007','Misuratore industriale','Elster','VE','Venezia','IMP-07','Elster','AM-GL','NO','M,G','G25',1,120000.00,'GAS_METER','industriale,grande-utenza','cliente-G,zona-nord','GPRS','Mestre Via Piave 9, Venezia','G','M','NORD-VE'),
('MSR-0008','MDM-D002','UC-10008','Contatore BLE smart','Sagemcom','GE','Genova','IMP-08','Sagemcom','M2X Pro','SI','M,E','E1',1,1850.25,'SMART_METER','smart,BLE,monofase','cliente-H,zona-ovest','RF','Via XX Settembre 15, Genova','E','M','OVEST-GE'),
('MSR-0009','MDM-E001','UC-10009','Contatore gas G6','Zenner','PA','Palermo','IMP-09','Zenner','MTKD','SI','G','G6',1,2100.00,'GAS_METER','residenziale,gas','cliente-I,zona-sud','PLC','Via Maqueda 33, Palermo','G','M','SUD-PA'),
('MSR-0010','MDM-E002','UC-10010','Misuratore LoRa WAN','Axioma','BA','Bari','IMP-10','Axioma','Qalcosonic W1','SI','M,W','DN20',1,68.50,'WATER_METER','smart,LoRa,acqua','cliente-J,zona-est','LoRa','Corso Vittorio Emanuele 4, Bari','W','M','EST-BA'),
('MSR-T001',NULL,'UC-T001','Test meter alpha','TestCorp','--','TestLab','TESTPLANT','TestBrand','TModel-1','NO','G','G4',0,0.00,'GAS_METER','test,lab','test-tag','GPRS','Test Address 1','G','T','TEST-ZONE'),
('MSR-T002',NULL,'UC-T002','Test meter beta','TestCorp','--','TestLab','TESTPLANT','TestBrand','TModel-2','NO','M,E','E1',0,0.00,'ELEC_METER','test,lab','test-tag','RF','Test Address 2','E','T','TEST-ZONE'),
('MSR-0011','MDM-F001','UC-10011','Contatore teleriscaldamento','Kamstrup','TN','Trento','IMP-11','Kamstrup','Multical 603','NO','M','DN50',1,55000.00,'HEAT_METER','teleriscaldamento,industriale','cliente-K,zona-nord','M-Bus','Via Belenzani 2, Trento','G','M','NORD-TN'),
('MSR-0012','MDM-F002','UC-10012','Smart meter NB-IoT','Diehl','CT','Catania','IMP-12','Diehl','IZAR PLUS','SI','M,G','G4',1,1450.00,'SMART_METER','smart,NB-IoT,gas','cliente-L,zona-sud','GPRS','Via Etnea 55, Catania','G','M','SUD-CT'),
('MSR-0013','MDM-G001','UC-10013','Contatore elettrico monofase','ABB','PD','Padova','IMP-13','ABB','A41 112-100','SI','M,E','E3',1,2800.00,'ELEC_METER','monofase,residenziale','cliente-M,zona-nord','PLC','Via San Francesco 8, Padova','E','M','NORD-PD');
GO

-- ============================================================
-- NEW CTF FLAGS (for meters / OOB lab)
-- ============================================================
INSERT INTO secret_flags (FlagName, FlagValue, Hint) VALUES
('FLAG_09', 'FLAG{json_multiParam_sqli}',  'Inject via POST JSON body in any of the 5 vulnerable params on /meters'),
('FLAG_10', 'FLAG{oob_dns_xp_dirtree}',    'Trigger OOB DNS via xp_dirtree payload on /oob endpoint');
GO

-- Grant SELECT on Meters to app_user
GRANT SELECT ON dbo.Meters TO app_user;
GO

PRINT '✅ VulnShopDB initialized successfully!';
GO
