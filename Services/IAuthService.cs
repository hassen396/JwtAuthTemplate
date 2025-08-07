using System.IdentityModel.Tokens.Jwt;
using JwtAuthApi.DTOs;
using JwtAuthApi.Models;

namespace JwtAuthApi.Interfaces
{
    public interface IAuthService
    {
        Task<TokenRefreshResult> RefreshTokenAsync(string refreshTokenString);
        public JwtSecurityToken GenerateAccessToken(User user);
    }
}