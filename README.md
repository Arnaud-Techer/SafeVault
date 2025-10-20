# SafeVault - Secure Web Application

SafeVault is a secure web application designed to manage sensitive data, including user credentials and financial records. This project demonstrates robust security practices to protect against common web vulnerabilities.

## 🔒 Security Features

### Input Validation & Sanitization
- **SQL Injection Prevention**: Comprehensive pattern detection and parameterized queries
- **XSS Protection**: HTML sanitization and malicious script detection
- **Input Sanitization**: Removal of dangerous characters and control sequences
- **Format Validation**: Strict validation for usernames and email addresses

### Database Security
- **Parameterized Queries**: All database operations use Entity Framework with parameterized queries
- **Input Escaping**: SQL input sanitization for additional protection
- **Connection Security**: Secure database connection configuration

### API Security
- **Request Validation**: Server-side validation for all API endpoints
- **Error Handling**: Secure error messages that don't leak sensitive information
- **Logging**: Comprehensive security event logging

## 🚀 Getting Started

### Prerequisites
- .NET 8.0 SDK
- SQL Server or SQL Server LocalDB
- Visual Studio 2022 or VS Code

### Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd SafeVault
   ```

2. **Restore packages**
   ```bash
   dotnet restore
   ```

3. **Update connection string** (if needed)
   Edit `appsettings.json` to configure your database connection:
   ```json
   {
     "ConnectionStrings": {
       "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=SafeVaultDb;Trusted_Connection=true;MultipleActiveResultSets=true"
     }
   }
   ```

4. **Run the application**
   ```bash
   dotnet run
   ```

5. **Access the application**
   - API: `https://localhost:7000/api/users`
   - Web Form: Open `webform.html` in your browser
   - Swagger UI: `https://localhost:7000/swagger`

## 🧪 Testing

Run the comprehensive security tests:

```bash
dotnet test
```

### Test Coverage
- **SQL Injection Tests**: Validates protection against various SQL injection patterns
- **XSS Tests**: Ensures XSS attack prevention
- **Input Validation Tests**: Tests username and email validation
- **Sanitization Tests**: Verifies proper input sanitization

## 📁 Project Structure

```
SafeVault/
├── Controllers/
│   └── UsersController.cs          # API endpoints with security validation
├── Data/
│   └── SafeVaultDbContext.cs       # Entity Framework context
├── Models/
│   └── User.cs                     # User model with data annotations
├── Services/
│   ├── InputValidationService.cs   # Core security validation service
│   └── UserService.cs              # Business logic with security checks
├── Tests/
│   └── TestInputValidation.cs      # Comprehensive security tests
├── webform.html                    # Secure web form with client-side validation
├── Program.cs                      # Application configuration
└── appsettings.json               # Configuration settings
```

## 🔧 API Endpoints

### Users API

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/users/{id}` | Get user by ID |
| GET | `/api/users/username/{username}` | Get user by username |
| POST | `/api/users` | Create new user |
| PUT | `/api/users/{id}` | Update user |
| DELETE | `/api/users/{id}` | Delete user |

### Example API Usage

**Create User:**
```bash
curl -X POST "https://localhost:7000/api/users" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "john_doe",
    "email": "john@example.com"
  }'
```

## 🛡️ Security Implementation Details

### Input Validation Service
The `InputValidationService` provides comprehensive security features:

- **SQL Injection Detection**: Regex patterns to detect common SQL injection attempts
- **XSS Detection**: Patterns to identify cross-site scripting attempts
- **HTML Sanitization**: Uses HtmlSanitizer library for safe HTML processing
- **Character Sanitization**: Removes control characters and dangerous symbols
- **Format Validation**: Strict validation for usernames and emails

### Database Security
- All database operations use Entity Framework with parameterized queries
- Additional SQL input sanitization as a defense-in-depth measure
- Proper error handling to prevent information leakage

### Client-Side Security
- Real-time input validation with malicious pattern detection
- HTML5 validation attributes for additional client-side checks
- Secure form submission with proper error handling

## 🚨 Security Considerations

### What This Project Protects Against
- ✅ SQL Injection attacks
- ✅ Cross-Site Scripting (XSS)
- ✅ Malicious input injection
- ✅ Control character attacks
- ✅ Format string attacks

### Additional Security Measures to Consider
- Authentication and authorization
- HTTPS enforcement
- Rate limiting
- Input length limits
- Content Security Policy (CSP)
- Security headers
- Regular security audits

## 📝 License

This project is for educational purposes and demonstrates secure coding practices in .NET applications.

## 🤝 Contributing

When contributing to this project, please ensure:
1. All security tests pass
2. New features include appropriate security validation
3. Follow secure coding practices
4. Update tests for new functionality

## 📚 Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [.NET Security Best Practices](https://docs.microsoft.com/en-us/aspnet/core/security/)
- [Entity Framework Security](https://docs.microsoft.com/en-us/ef/core/security/)
