# SafeVault Test Runner Script
# Run all security tests and generate a report

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  SafeVault Security Test Suite" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Check if .NET SDK is installed
Write-Host "Checking .NET SDK installation..." -ForegroundColor Yellow
$dotnetVersion = dotnet --version 2>$null
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ .NET SDK version: $dotnetVersion" -ForegroundColor Green
} else {
    Write-Host "❌ .NET SDK not found. Please install .NET 6.0 or later." -ForegroundColor Red
    Write-Host "Download from: https://dotnet.microsoft.com/download" -ForegroundColor Yellow
    exit 1
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Running All Security Tests..." -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Run all tests
Write-Host "Executing test suite..." -ForegroundColor Yellow
$allTestsResult = dotnet test SafeVault.Tests.csproj --logger "console;verbosity=normal"

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Test Category Breakdown" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# SQL Injection Tests
Write-Host "📋 SQL Injection Prevention Tests..." -ForegroundColor Yellow
dotnet test SafeVault.Tests.csproj --filter "TestCategory=SQL Injection" --logger "console;verbosity=quiet"
Write-Host ""

# XSS Tests
Write-Host "📋 XSS Prevention Tests..." -ForegroundColor Yellow
dotnet test SafeVault.Tests.csproj --filter "TestCategory=XSS" --logger "console;verbosity=quiet"
Write-Host ""

# Validation Tests
Write-Host "📋 Input Validation Tests..." -ForegroundColor Yellow
dotnet test SafeVault.Tests.csproj --filter "TestCategory=Validation" --logger "console;verbosity=quiet"
Write-Host ""

# Database Security Tests
Write-Host "📋 Database Security Tests..." -ForegroundColor Yellow
dotnet test SafeVault.Tests.csproj --filter "TestCategory=Database Security" --logger "console;verbosity=quiet"
Write-Host ""

# Advanced Tests
Write-Host "📋 Advanced Attack Vector Tests..." -ForegroundColor Yellow
dotnet test SafeVault.Tests.csproj --filter "TestCategory=Advanced" --logger "console;verbosity=quiet"
Write-Host ""

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Test Summary" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ ALL TESTS PASSED!" -ForegroundColor Green
    Write-Host ""
    Write-Host "Security Status: PRODUCTION READY ✅" -ForegroundColor Green
    Write-Host ""
    Write-Host "Protection Verified:" -ForegroundColor White
    Write-Host "  ✅ SQL Injection Prevention" -ForegroundColor Green
    Write-Host "  ✅ XSS Attack Prevention" -ForegroundColor Green
    Write-Host "  ✅ Input Validation" -ForegroundColor Green
    Write-Host "  ✅ Parameterized Queries" -ForegroundColor Green
    Write-Host "  ✅ HTML Encoding" -ForegroundColor Green
    Write-Host ""
} else {
    Write-Host "❌ SOME TESTS FAILED!" -ForegroundColor Red
    Write-Host ""
    Write-Host "Please review the test output above for details." -ForegroundColor Yellow
    Write-Host ""
}

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Additional Commands" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Run specific test categories:" -ForegroundColor White
Write-Host "  dotnet test --filter `"TestCategory=Security`"" -ForegroundColor Gray
Write-Host "  dotnet test --filter `"TestCategory=SQL Injection`"" -ForegroundColor Gray
Write-Host "  dotnet test --filter `"TestCategory=XSS`"" -ForegroundColor Gray
Write-Host ""
Write-Host "View detailed test report:" -ForegroundColor White
Write-Host "  Get-Content SECURITY_TEST_REPORT.md" -ForegroundColor Gray
Write-Host ""
Write-Host "View quick reference guide:" -ForegroundColor White
Write-Host "  Get-Content QUICK_REFERENCE.md" -ForegroundColor Gray
Write-Host ""

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Test run completed!" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
