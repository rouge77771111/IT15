using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;
using SmartLink.Data;
using SmartLink.Models;
using SmartLink.Services;

namespace SmartLink.Controllers
{
    [Authorize(Roles = "SuperAdmin,SystemAdmin,HR")]
    public class UsersController : Controller
    {
        private readonly UserManager<IdentityUser> _userManager;
        private readonly RoleManager<IdentityRole> _roleManager;
        private readonly SignInManager<IdentityUser> _signInManager;
        private readonly IAuditService _auditService;
        private readonly ApplicationDbContext _context;
        private readonly INotificationService _notificationService;
        private readonly IInAppNotificationService _inAppNotificationService;

        public UsersController(
            UserManager<IdentityUser> userManager,
            RoleManager<IdentityRole> roleManager,
            SignInManager<IdentityUser> signInManager,
            IAuditService auditService,
            ApplicationDbContext context,
            INotificationService notificationService,
            IInAppNotificationService inAppNotificationService)
        {
            _userManager = userManager;
            _roleManager = roleManager;
            _signInManager = signInManager;
            _auditService = auditService;
            _context = context;
            _notificationService = notificationService;
            _inAppNotificationService = inAppNotificationService;
        }

        [Authorize(Roles = "SuperAdmin,SystemAdmin,HR")]
        public async Task<IActionResult> Index(string? role, string? searchString, int? page)
        {
            var currentUser = await _userManager.GetUserAsync(User);
            if (currentUser == null) return Challenge();

            var allUsers = await _userManager.Users.ToListAsync();
            var userViewModels = new List<UserViewModel>();

            foreach (var user in allUsers)
            {
                if (user == null || user.Id == currentUser.Id) continue;

                var roles = await _userManager.GetRolesAsync(user);
                var userRole = roles.FirstOrDefault() ?? "Employee";

                if (CanManageUser(currentUser, userRole, user.Id))
                {
                    bool matchesRole = string.IsNullOrEmpty(role) || userRole == role;

                    bool matchesSearch = string.IsNullOrEmpty(searchString) ||
                        (user.Email != null && user.Email.Contains(searchString, StringComparison.OrdinalIgnoreCase)) ||
                        userRole.Contains(searchString, StringComparison.OrdinalIgnoreCase);

                    if (matchesRole && matchesSearch)
                    {
                        userViewModels.Add(new UserViewModel
                        {
                            Id = user.Id,
                            Email = user.Email,
                            Role = userRole
                        });
                    }
                }
            }

            var roleOrder = new Dictionary<string, int>
            {
                { "SuperAdmin", 1 },
                { "SystemAdmin", 2 },
                { "HR", 3 },
                { "Inventory Staff", 4 },
                { "Employee", 5 }
            };

            var sortedViewModels = userViewModels
                .OrderBy(u => roleOrder.ContainsKey(u.Role) ? roleOrder[u.Role] : 99)
                .ThenBy(u => u.Email)
                .ToList();

            var availableRoles = new List<string>();

            if (User.IsInRole("SuperAdmin"))
            {
                availableRoles.Add("SystemAdmin");
                availableRoles.Add("HR");
                availableRoles.Add("Inventory Staff");
                availableRoles.Add("Employee");
            }
            else if (User.IsInRole("SystemAdmin") || User.IsInRole("HR"))
            {
                availableRoles.Add("HR");
                availableRoles.Add("Inventory Staff");
                availableRoles.Add("Employee");
            }

            ViewBag.AllRoles = availableRoles;
            ViewBag.SelectedRole = role;
            ViewBag.SearchString = searchString;

            ViewBag.RoleDisplayNames = new Dictionary<string, string>
            {
                { "SuperAdmin", "Super Admin" },
                { "SystemAdmin", "System Admin" },
                { "HR", "HR" },
                { "Inventory Staff", "Inventory Staff" },
                { "Employee", "Employee" }
            };

            ViewBag.TotalUsers = userViewModels.Count;
            ViewBag.SuperAdminCount = userViewModels.Count(u => u.Role == "SuperAdmin");
            ViewBag.SystemAdminCount = userViewModels.Count(u => u.Role == "SystemAdmin");

            return View(PaginatedList<UserViewModel>.Create(sortedViewModels, page ?? 1, 10));
        }

        public IActionResult Create()
        {
            ViewBag.IsSuperAdmin = User.IsInRole("SuperAdmin");
            ViewBag.Roles = GetAllowedRolesSelectList();
            return View();
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Create(string email, string password, string role)
        {
            if (!IsRoleAllowed(role))
            {
                ModelState.AddModelError("", "You are not authorized to assign this role.");
                ViewBag.IsSuperAdmin = User.IsInRole("SuperAdmin");
                ViewBag.Roles = GetAllowedRolesSelectList();
                return View();
            }

            var user = new IdentityUser
            {
                UserName = email,
                Email = email,
                EmailConfirmed = true
            };

            var result = await _userManager.CreateAsync(user, password);

            if (result.Succeeded)
            {
                await _userManager.AddToRoleAsync(user, role);

                var currentUser = await _userManager.GetUserAsync(User);
                if (currentUser == null) return Challenge();

                var currentRoles = await _userManager.GetRolesAsync(currentUser);

                await _auditService.LogAsync(
                    currentUser.Id,
                    currentUser.Email!,
                    currentRoles.FirstOrDefault() ?? "",
                    "CREATE",
                    $"Created user account: {email} with role {role}.",
                    HttpContext.Connection.RemoteIpAddress?.ToString()
                );

                await _notificationService.SendToRoleAsync(
                    "SuperAdmin",
                    "👤 New User Created",
                    $"{email} has been added as {role} by {currentUser.Email}."
                );

                await _inAppNotificationService.CreateForRoleAsync(
                    "SuperAdmin",
                    "👤 New User Created",
                    $"{email} added as {role}.",
                    "User",
                    "bi-person-plus",
                    "/Users/Index"
                );

                return RedirectToAction(nameof(Index));
            }

            foreach (var error in result.Errors)
            {
                ModelState.AddModelError("", error.Description);
            }

            ViewBag.IsSuperAdmin = User.IsInRole("SuperAdmin");
            ViewBag.Roles = GetAllowedRolesSelectList();
            return View();
        }

        public async Task<IActionResult> Edit(string id)
        {
            if (id == null) return NotFound();

            var currentUser = await _userManager.GetUserAsync(User);
            if (currentUser == null) return Challenge();

            var user = await _userManager.FindByIdAsync(id);
            if (user == null) return NotFound();

            var roles = await _userManager.GetRolesAsync(user);
            string currentRole = roles.FirstOrDefault() ?? "Employee";

            bool isOwnAccount = user.Id == currentUser.Id;

            if (!CanManageUser(currentUser, currentRole, user.Id))
            {
                return Forbid();
            }

            var model = new EditUserViewModel
            {
                Id = user.Id,
                Email = user.Email,
                CurrentRole = currentRole,
                NewRole = currentRole,
                IsOwnAccount = isOwnAccount
            };

            ViewBag.IsAlpha = User.IsInRole("SuperAdmin");
            ViewBag.IsEditingOwnAccount = isOwnAccount;

            ViewBag.Roles = User.IsInRole("SuperAdmin") && !isOwnAccount
                ? GetAllowedRolesForEditSelectList()
                : GetAllowedRolesSelectList();

            return View(model);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Edit(string id, EditUserViewModel model)
        {
            if (id != model.Id) return NotFound();

            var currentUser = await _userManager.GetUserAsync(User);
            if (currentUser == null) return Challenge();

            var user = await _userManager.FindByIdAsync(id);
            if (user == null) return NotFound();

            bool isOwnAccount = user.Id == currentUser.Id;

            var roles = await _userManager.GetRolesAsync(user);
            string currentDbRole = roles.FirstOrDefault() ?? "Employee";

            if (!CanManageUser(currentUser, currentDbRole, user.Id))
                return Forbid();

            if (isOwnAccount)
            {
                return RedirectToAction(nameof(Index));
            }

            bool roleAllowed = User.IsInRole("SuperAdmin")
                ? GetAllowedRolesForEditList().Contains(model.NewRole)
                : IsRoleAllowed(model.NewRole);

            if (!roleAllowed) return Forbid();

            if (ModelState.IsValid)
            {
                if (model.NewRole != currentDbRole)
                {
                    await _userManager.RemoveFromRoleAsync(user, currentDbRole);
                    await _userManager.AddToRoleAsync(user, model.NewRole);

                    var myRoles = await _userManager.GetRolesAsync(currentUser);

                    await _auditService.LogAsync(
                        currentUser.Id,
                        currentUser.Email!,
                        myRoles.FirstOrDefault() ?? "",
                        "UPDATE",
                        $"Changed role of {user.Email} from {currentDbRole} to {model.NewRole}.",
                        HttpContext.Connection.RemoteIpAddress?.ToString()
                    );
                }

                return RedirectToAction(nameof(Index));
            }

            model.IsOwnAccount = isOwnAccount;
            ViewBag.IsAlpha = User.IsInRole("SuperAdmin");
            ViewBag.IsEditingOwnAccount = isOwnAccount;

            ViewBag.Roles = User.IsInRole("SuperAdmin") && !isOwnAccount
                ? GetAllowedRolesForEditSelectList()
                : GetAllowedRolesSelectList();

            return View(model);
        }

        public async Task<IActionResult> ResetPassword(string id)
        {
            if (id == null) return NotFound();

            var currentUser = await _userManager.GetUserAsync(User);
            if (currentUser == null) return Challenge();

            var user = await _userManager.FindByIdAsync(id);
            if (user == null) return NotFound();

            var roles = await _userManager.GetRolesAsync(user);
            string userRole = roles.FirstOrDefault() ?? "Employee";

            if (!CanManageUser(currentUser, userRole, user.Id))
                return Forbid();

            return View(new ResetPasswordViewModel
            {
                Id = user.Id,
                Email = user.Email
            });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ResetPassword(ResetPasswordViewModel model)
        {
            if (!ModelState.IsValid) return View(model);

            var currentUser = await _userManager.GetUserAsync(User);
            if (currentUser == null) return Challenge();

            var user = await _userManager.FindByIdAsync(model.Id);
            if (user == null) return NotFound();

            var roles = await _userManager.GetRolesAsync(user);
            string userRole = roles.FirstOrDefault() ?? "Employee";

            if (!CanManageUser(currentUser, userRole, user.Id))
                return Forbid();

            var token = await _userManager.GeneratePasswordResetTokenAsync(user);
            var result = await _userManager.ResetPasswordAsync(user, token, model.NewPassword);

            if (result.Succeeded)
            {
                var myRoles = await _userManager.GetRolesAsync(currentUser);

                await _auditService.LogAsync(
                    currentUser.Id,
                    currentUser.Email!,
                    myRoles.FirstOrDefault() ?? "",
                    "SECURITY",
                    $"Reset password for {user.Email}.",
                    HttpContext.Connection.RemoteIpAddress?.ToString(),
                    isCritical: true
                );

                return RedirectToAction(nameof(Index));
            }

            foreach (var error in result.Errors)
            {
                ModelState.AddModelError("", error.Description);
            }

            return View(model);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Delete(string id)
        {
            if (!User.IsInRole("SuperAdmin")) return Forbid();

            var currentUser = await _userManager.GetUserAsync(User);
            if (currentUser == null) return Challenge();

            var user = await _userManager.FindByIdAsync(id);
            if (user == null) return NotFound();

            if (user.Id == currentUser.Id) return Forbid();

            var roles = await _userManager.GetRolesAsync(user);
            string targetRole = roles.FirstOrDefault() ?? "Employee";

            if (targetRole == "SuperAdmin") return Forbid();

            var deletedEmail = user.Email;

            await _userManager.DeleteAsync(user);

            await _auditService.LogAsync(
                currentUser.Id,
                currentUser.Email!,
                "SuperAdmin",
                "DELETE",
                $"Deleted user account: {deletedEmail} (role: {targetRole}).",
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                isCritical: true
            );

            await _notificationService.SendToRoleAsync(
                "SuperAdmin",
                "🗑️ User Deleted",
                $"{deletedEmail} ({targetRole}) has been removed by {currentUser.Email}."
            );

            await _inAppNotificationService.CreateForRoleAsync(
                "SuperAdmin",
                "🗑️ User Deleted",
                $"{deletedEmail} has been removed.",
                "User",
                "bi-person-dash",
                "/Users/Index"
            );

            return RedirectToAction(nameof(Index));
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> DeleteSelf(string password)
        {
            var currentUser = await _userManager.GetUserAsync(User);
            if (currentUser == null) return Challenge();

            if (!User.IsInRole("SuperAdmin")) return Forbid();

            var passwordValid = await _userManager.CheckPasswordAsync(currentUser, password);

            if (!passwordValid)
            {
                TempData["DeleteError"] = "Incorrect password. Account deletion cancelled.";
                return RedirectToAction(nameof(Edit), new { id = currentUser.Id });
            }

            var selfEmail = currentUser.Email;

            await _auditService.LogAsync(
                currentUser.Id,
                selfEmail!,
                "SuperAdmin",
                "SECURITY",
                $"Super Admin self-deleted account: {selfEmail}.",
                HttpContext.Connection.RemoteIpAddress?.ToString(),
                isCritical: true
            );

            await _userManager.DeleteAsync(currentUser);
            await _signInManager.SignOutAsync();

            return Redirect("/");
        }

        private bool CanManageUser(IdentityUser? me, string targetRole, string targetId)
        {
            if (me == null) return false;

            if (me.Id == targetId) return true;

            if (User.IsInRole("SuperAdmin"))
            {
                return targetRole != "SuperAdmin";
            }

            if (User.IsInRole("SystemAdmin") || User.IsInRole("HR"))
            {
                return targetRole == "HR" ||
                       targetRole == "Inventory Staff" ||
                       targetRole == "Employee";
            }

            return false;
        }

        private List<string> GetAllowedRolesList()
        {
            var roles = new List<string>();

            if (User.IsInRole("SuperAdmin"))
            {
                roles.Add("SystemAdmin");
                roles.Add("HR");
                roles.Add("Inventory Staff");
                roles.Add("Employee");
            }
            else if (User.IsInRole("SystemAdmin") || User.IsInRole("HR"))
            {
                roles.Add("HR");
                roles.Add("Inventory Staff");
                roles.Add("Employee");
            }

            return roles;
        }

        private List<string> GetAllowedRolesForEditList()
        {
            var roles = GetAllowedRolesList();

            if (User.IsInRole("SuperAdmin"))
            {
                roles.Insert(0, "SuperAdmin");
            }

            return roles;
        }

        private SelectList GetAllowedRolesSelectList()
        {
            return new SelectList(GetAllowedRolesList());
        }

        private SelectList GetAllowedRolesForEditSelectList()
        {
            return new SelectList(GetAllowedRolesForEditList());
        }

        private bool IsRoleAllowed(string role)
        {
            return GetAllowedRolesList().Contains(role);
        }

        [Authorize(Roles = "HR,SystemAdmin,SuperAdmin")]
        public async Task<IActionResult> EmployeeRecords(string? searchString, int? page)
        {
            var allUsers = await _userManager.Users.ToListAsync();
            var records = new List<EmployeeRecordViewModel>();

            foreach (var user in allUsers)
            {
                if (user == null) continue;

                var roles = await _userManager.GetRolesAsync(user);
                var role = roles.FirstOrDefault() ?? "Employee";

                if (role == "HR" || role == "Inventory Staff" || role == "Employee")
                {
                    if (!string.IsNullOrEmpty(searchString) &&
                        !(user.Email != null && user.Email.Contains(searchString, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    var pendingLeaves = await _context.LeaveRequests.CountAsync(l => l.UserID == user.Id && l.Status == "Pending");
                    var approvedLeaves = await _context.LeaveRequests.CountAsync(l => l.UserID == user.Id && l.Status == "Approved");

                    records.Add(new EmployeeRecordViewModel
                    {
                        Id = user.Id,
                        Email = user.Email ?? "",
                        Role = role,
                        PendingLeaves = pendingLeaves,
                        ApprovedLeaves = approvedLeaves
                    });
                }
            }

            var sortedRecords = records.OrderBy(r => r.Email).ToList();

            ViewBag.SearchString = searchString;
            ViewBag.TotalCount = sortedRecords.Count;

            return View(PaginatedList<EmployeeRecordViewModel>.Create(sortedRecords, page ?? 1, 10));
        }
    }
}