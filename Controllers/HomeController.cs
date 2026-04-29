using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SmartLink.Data;
using SmartLink.Models;
using SmartLink.Services;
using System.Diagnostics;

namespace SmartLink.Controllers
{
    [Authorize]
    public class HomeController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly UserManager<IdentityUser> _userManager;

        private static readonly DateTime _appStartTime = DateTime.UtcNow;

        public HomeController(ApplicationDbContext context, UserManager<IdentityUser> userManager)
        {
            _context = context;
            _userManager = userManager;
        }

        public async Task<IActionResult> Index()
        {
            // ── Shared data ──
            var settings = await _context.SystemSettings.FirstOrDefaultAsync();
            int threshold = settings?.LowStockThreshold ?? 10;

            var totalProducts = await _context.Products.CountAsync();
            var lowStockCount = await _context.Products.Where(p => p.StockQuantity <= threshold).CountAsync();
            var totalValue = await _context.Products.SumAsync(p => (decimal?)p.StockQuantity * p.Price) ?? 0m;
            int pendingLeaves = 0;

            var today = PhilippineTime.Today;

            // ✅ SINGLE DECLARATION (FIXED)
            var currentUser = await _userManager.GetUserAsync(User);
            var currentUserId = currentUser?.Id ?? "";
            ViewBag.UserEmail = currentUser?.Email ?? "User";

            var onLeaveToday = await _context.LeaveRequests
                .CountAsync(l => l.Status == "Approved" && l.StartDate <= today && l.EndDate >= today);

            // ── SuperAdmin & SystemAdmin ──
            if (User.IsInRole("SuperAdmin") || User.IsInRole("SystemAdmin"))
            {
                if (User.IsInRole("SuperAdmin"))
                {
                    var sysAdmins = await _userManager.GetUsersInRoleAsync("SystemAdmin");
                    var sysAdminIds = sysAdmins.Select(u => u.Id).ToHashSet();
                    pendingLeaves = await _context.LeaveRequests
                        .CountAsync(l => l.Status == "Pending" && sysAdminIds.Contains(l.UserID));
                }
                else
                {
                    var deptManagers = await _userManager.GetUsersInRoleAsync("DepartmentManager");
                    var deptManagerIds = deptManagers.Select(u => u.Id).ToHashSet();
                    pendingLeaves = await _context.LeaveRequests
                        .CountAsync(l => l.Status == "Pending" && deptManagerIds.Contains(l.UserID));
                }

                ViewBag.TotalProducts = totalProducts;
                ViewBag.LowStockCount = lowStockCount;
                ViewBag.TotalValue = totalValue;

                // ✅ reuse currentUserId (no redeclare)
                ViewBag.UserApproved = await _context.LeaveRequests
                    .CountAsync(l => l.UserID == currentUserId && l.Status == "Approved");

                ViewBag.UserPending = await _context.LeaveRequests
                    .CountAsync(l => l.UserID == currentUserId && l.Status == "Pending");

                return View();
            }

            // ── Department Manager ──
            else if (User.IsInRole("DepartmentManager"))
            {
                var superAdmins = await _userManager.GetUsersInRoleAsync("SuperAdmin");
                var allUsers = await _userManager.Users.CountAsync();
                ViewBag.TeamCount = allUsers - superAdmins.Count;

                var empUsers = await _userManager.GetUsersInRoleAsync("Employee");
                var whUsers = await _userManager.GetUsersInRoleAsync("WarehouseStaff");
                var subIds = empUsers.Select(u => u.Id).Concat(whUsers.Select(u => u.Id)).ToHashSet();

                ViewBag.PendingLeaves = await _context.LeaveRequests
                    .CountAsync(l => l.Status == "Pending" && subIds.Contains(l.UserID));

                ViewBag.OnLeaveToday = onLeaveToday;
                ViewBag.TotalProducts = totalProducts;
                ViewBag.LowStockCount = lowStockCount;

                ViewBag.InStockPercent = totalProducts > 0
                    ? ((totalProducts - lowStockCount) * 100) / totalProducts
                    : 0;

                var oldestPending = await _context.LeaveRequests
                    .Where(l => l.Status == "Pending")
                    .OrderBy(l => l.DateRequested)
                    .Select(l => l.DateRequested)
                    .FirstOrDefaultAsync();

                if (oldestPending != default)
                {
                    var daysAgo = (PhilippineTime.Now - oldestPending).Days;
                    ViewBag.OldestPendingDays = daysAgo == 0 ? "Today" : $"{daysAgo} day{(daysAgo == 1 ? "" : "s")} ago";
                }
                else
                {
                    ViewBag.OldestPendingDays = "None";
                }

                var teamCount = (int)ViewBag.TeamCount;
                ViewBag.OnLeavePercent = teamCount > 0 ? (onLeaveToday * 100) / teamCount : 0;

                ViewBag.PendingOrders = await _context.PurchaseOrders.CountAsync(po => po.Status == "Pending");

                // ✅ reuse
                ViewBag.UserApproved = await _context.LeaveRequests
                    .CountAsync(l => l.UserID == currentUserId && l.Status == "Approved");

                ViewBag.UserPending = await _context.LeaveRequests
                    .CountAsync(l => l.UserID == currentUserId && l.Status == "Pending");

                return View("ManagerDashboard");
            }

            // ── Employee / Warehouse ──
            else
            {
                var userApproved = await _context.LeaveRequests
                    .CountAsync(l => l.UserID == currentUserId && l.Status == "Approved");

                var userPending = await _context.LeaveRequests
                    .CountAsync(l => l.UserID == currentUserId && l.Status == "Pending");

                var approvedLeaves = await _context.LeaveRequests
                    .Where(l => l.UserID == currentUserId && l.Status == "Approved")
                    .Select(l => new { l.StartDate, l.EndDate })
                    .ToListAsync();

                var totalLeaveDaysUsed = approvedLeaves.Sum(l => (l.EndDate - l.StartDate).Days + 1);

                var totalLeaveAllowance = 15;
                var leaveBalance = totalLeaveAllowance - totalLeaveDaysUsed;
                if (leaveBalance < 0) leaveBalance = 0;

                ViewBag.LeaveBalance = leaveBalance;
                ViewBag.LeavesUsed = totalLeaveDaysUsed;
                ViewBag.LeaveAllowance = totalLeaveAllowance;
                ViewBag.LeaveUsedPercent = totalLeaveAllowance > 0
                    ? (totalLeaveDaysUsed * 100) / totalLeaveAllowance
                    : 0;

                ViewBag.UserPending = userPending;
                ViewBag.UserApproved = userApproved;

                var nextPayDate = new DateTime(
                    PhilippineTime.Now.Year,
                    PhilippineTime.Now.Month,
                    DateTime.DaysInMonth(PhilippineTime.Now.Year, PhilippineTime.Now.Month)
                );

                ViewBag.NextPayDate = nextPayDate.ToString("MMM dd");
                ViewBag.LatestPayPeriod = $"{PhilippineTime.Now:MMM} 1 – {PhilippineTime.Now:MMM} 15, {PhilippineTime.Now.Year}";

                ViewBag.TotalProducts = totalProducts;
                ViewBag.LowStockCount = lowStockCount;

                return View("EmployeeDashboard");
            }
        }

        public IActionResult Privacy()
        {
            return View();
        }

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error()
        {
            return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }
    }
}