using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using JwtAuthApi.DTOs;
using JwtAuthApi.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using JwtAuthApi.Data;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;

namespace JwtAuthApi.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly UserManager<User> _userManager;
        private readonly IConfiguration _configuration;

        private readonly ApplicationDbContext _context;

        public AuthController(UserManager<User> userManager, IConfiguration configuration, ApplicationDbContext context)
        {
            _userManager = userManager;
            _configuration = configuration;
            _context = context;
        }


        //register new user
        [HttpPost("register")]
        public async Task<IActionResult> Register([FromBody] RegisterDto registerDto)
        {
            var user = new User
            {
                FirstName = registerDto.FirstName,
                LastName = registerDto.LastName,
                Email = registerDto.Email,
                UserName = registerDto.Email,
            };
            var result = await _userManager.CreateAsync(user, registerDto.Password);
            if (!result.Succeeded)
                return BadRequest(result.Errors);
            return Ok("user created successfully");
        }

        //login
        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] LoginDto loginDto)
        {
            var user = await _userManager.FindByEmailAsync(loginDto.Email);
            if (user == null || !await _userManager.CheckPasswordAsync(user, loginDto.Password))
            {
                return Unauthorized();
            }

            var accessToken = GenerateAccessToken(user);
            var refreshToken = await CreateAndStoreRefreshToken(user.Id);

            // Set the refresh token in a secure, HttpOnly cookie
            SetRefreshTokenCookie(refreshToken);

            return Ok(new { accessToken = new JwtSecurityTokenHandler().WriteToken(accessToken) });
        }


        /// <summary>
        /// Generates a new refresh token for the specified user, saves it to the database, and returns the created token.
        /// </summary>
        /// <param name="user">The user for whom the refresh token is being generated.</param>
        /// <returns>
        /// A task that represents the asynchronous operation. The task result contains the newly created <see cref="RefreshToken"/>.
        /// </returns>
        private async Task<RefreshToken> CreateAndStoreRefreshToken(Guid userId)
        {
            var refreshToken = new RefreshToken
            {
                Token = GenerateSecureTokenString(), // or a more secure method
                Expires = DateTime.UtcNow.AddDays(7),
                UserId = userId
            };

            _context.RefreshTokens.Add(refreshToken);
            await _context.SaveChangesAsync();
            SetRefreshTokenCookie(refreshToken);
            return refreshToken;
        }


        // Helper method to set the cookie
        private void SetRefreshTokenCookie(RefreshToken refreshToken)
        {
            var cookieOptions = new CookieOptions
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.Strict,
                Expires = refreshToken.Expires
            };
            Response.Cookies.Append("X-Refresh-Token", refreshToken.Token, cookieOptions);
        }



        private static string GenerateSecureTokenString()
        {
            // 32 bytes will give us 256 bits which is a good size for a token
            var randomNumber = new byte[32];

            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(randomNumber);
                return Convert.ToBase64String(randomNumber)
                    .Replace("/", "_")  // Replace URL unsafe characters
                    .Replace("+", "-")
                    .TrimEnd('=');      // Remove padding for cleaner URLs
            }
        }


        //generate a access token
        private JwtSecurityToken GenerateAccessToken(User user)
        {
            
            var claims = new[]
            {
                // new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Email, user.Email!),
            };

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_configuration["Jwt:Key"]!));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var accessToken = new JwtSecurityToken(
                issuer: _configuration["Jwt:Issuer"],
                audience: _configuration["Jwt:Audience"],
                claims: claims,
                expires: DateTime.UtcNow.AddMinutes(5),
                signingCredentials: creds
            );
            return accessToken;
            // return Ok(new { accessToken = new JwtSecurityTokenHandler().WriteToken(accessToken) });

        }


        [HttpGet("profile")]
        [Authorize]
        public async Task<IActionResult> GetProfile()
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (userId == null)
            {
                return Unauthorized();
            }

            var user = await _userManager.FindByIdAsync(userId);
            if (user == null)
            {
                return NotFound();
            }

            return Ok(new
            {
                user.FirstName,
                user.LastName,
                user.Email
            });
        }


        [HttpPost("refresh")]
        public async Task<IActionResult> RefreshToken()
        {
            var refreshTokenString = Request.Cookies["X-Refresh-Token"];

            if (string.IsNullOrEmpty(refreshTokenString))
                return Unauthorized("Invalid Cookie: Missng refresh token");

            var storedToken = await _context.RefreshTokens
            .Include(rt => rt.User)
            .SingleOrDefaultAsync(rt => rt.Token == refreshTokenString);
            if (storedToken == null || storedToken.Expires <= DateTime.UtcNow || storedToken.IsRevoked)
            {
                //since this could be a try to compromize i should revoked all active ref tokens
                return Unauthorized("Invalid or expired refresh token.");
            }



            var user = await _userManager.FindByIdAsync(storedToken.UserId.ToString());
            if (user == null)
            {
                return Unauthorized("User not found.");
            }
            //Revoke the old token
            storedToken.IsRevoked = true;
            await _context.SaveChangesAsync();

            //Issue new access and refresh token
            var newAccessToken = GenerateAccessToken(user);
            var newRefreshToken = await CreateAndStoreRefreshToken(user.Id);

            //Set the new refresh token in the cookie
            SetRefreshTokenCookie(newRefreshToken);

            return Ok(new { accessToken = new JwtSecurityTokenHandler().WriteToken(newAccessToken) });

        }




        [Authorize]
        [HttpGet("test")]
        public IActionResult Test()
        {
            return Ok("This is a test endpoint for authenticated users.");
        }




        [HttpPost("logout")]
        [Authorize]
        public async Task<IActionResult> Logout()
        {
            var refreshTokenString = Request.Cookies["X-Refresh-Token"];
            if (string.IsNullOrEmpty(refreshTokenString))
                return BadRequest("no refresh token to invalidate");

            var storedToken = await _context.RefreshTokens
                .SingleOrDefaultAsync(rt => rt.Token == refreshTokenString);

            if (storedToken != null)
            {
                storedToken.IsRevoked = true;
                _context.Update(storedToken);//optional and can be removed, cause ef trucks it automatically
                await _context.SaveChangesAsync();
            }

                Response.Cookies.Delete("X-Refresh-Token");

                return Ok(new { message = "Logout successfully"});
        }

    }
}
