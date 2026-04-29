using Microsoft.AspNetCore.Identity;

namespace SmartLink.Data
{
    public static class ContextSeed
    {
        public static async Task SeedRolesAsync(UserManager<IdentityUser> userManager, RoleManager<IdentityRole> roleManager)
        {
            // 🔥 1. DEFINE YOUR FINAL ROLES
            string[] roleNames =
            {
                "SuperAdmin",
                "SystemAdmin",
                "HR",
                "Inventory Staff",
                "Employee"
            };

            // 🔁 CREATE ROLES IF NOT EXIST
            foreach (var roleName in roleNames)
            {
                if (!await roleManager.RoleExistsAsync(roleName))
                {
                    await roleManager.CreateAsync(new IdentityRole(roleName));
                }
            }

            // 🔥 2. DEFINE DEFAULT USERS PER ROLE
            var users = new List<(string Email, string Role)>
            {
                ("alpha@mobileops.com", "SuperAdmin"),
                ("admin@mobileops.com", "SystemAdmin"),
                ("hr@mobileops.com", "HR"),
                ("inventory@mobileops.com", "Inventory Staff"),
                ("employee@mobileops.com", "Employee")
            };

            // 🔁 CREATE USERS & ASSIGN ROLES
            foreach (var (email, role) in users)
            {
                var userCheck = await userManager.FindByEmailAsync(email);

                if (userCheck == null)
                {
                    var newUser = new IdentityUser
                    {
                        UserName = email,
                        Email = email,
                        EmailConfirmed = true,
                        PhoneNumberConfirmed = true
                    };

                    // 🔐 DEFAULT PASSWORD
                    var result = await userManager.CreateAsync(newUser, "Password123!");

                    if (result.Succeeded)
                    {
                        await userManager.AddToRoleAsync(newUser, role);
                    }
                }
            }
        }
    }
}