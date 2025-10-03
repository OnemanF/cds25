using System.ComponentModel.DataAnnotations;
using Api.Etc;
using Api.Models.Dtos.Requests;
using Api.Models.Dtos.Responses;
using Api.Services;
using DataAccess.Entities;
using DataAccess.Repositories;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;

public class AuthService(
    ILogger<AuthService> logger,
    IPasswordHasher<User> passwordHasher,
    IRepository<User> userRepository
) : IAuthService
{
    public AuthUserInfo Authenticate(LoginRequest request)
    {
        var user = userRepository.Query().SingleOrDefault(u => u.Email == request.Email);

        if (user == null)
        {
            logger.LogWarning("Authentication failed: user with email {Email} not found", request.Email);
            throw new AuthenticationError();
        }

        var result = passwordHasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
        if (result == PasswordVerificationResult.Success)
        {
            return MapToAuthUserInfo(user);
        }

        logger.LogWarning("Authentication failed: invalid password for email {Email}", request.Email);
        throw new AuthenticationError();
    }

    public async Task<AuthUserInfo> Register(RegisterRequest request)
    {
        var exists = userRepository.Query().Any(u => u.Email == request.Email);
        if (exists)
        {
            throw new ValidationException("Email is already in use");
        }

        var user = new User
        {
            UserName = request.UserName,
            Email = request.Email,
            EmailConfirmed = true,
            Role = Role.Reader,
            PasswordHash = passwordHasher.HashPassword(null, request.Password)
        };

        await userRepository.Add(user);

        return MapToAuthUserInfo(user);
    }

    private static AuthUserInfo MapToAuthUserInfo(User user) =>
        new(
            user.Id,
            user.UserName,
            user.Role.ToString()
        );
}