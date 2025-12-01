package org.AuthService.controller;

import lombok.AllArgsConstructor;
import org.AuthService.dto.JwtResponseDto;
import org.AuthService.dto.UserInfoDto;
import org.AuthService.entities.RefreshToken;
import org.AuthService.service.JwtService;
import org.AuthService.service.RefreshTokenService;
import org.AuthService.service.UserDetailsServcieImpl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AllArgsConstructor
public class AuthController {


    private final JwtService jwtService;
    private final UserDetailsServcieImpl userDetailsServcieImpl;
    private final RefreshTokenService refreshTokenService;


    @PostMapping("/auth/v1/signup")
    public ResponseEntity signUp(@RequestBody UserInfoDto userInfoDto){
        try{
            Boolean isSignedUp = userDetailsServcieImpl.signUp(userInfoDto);
            if(Boolean.FALSE.equals(isSignedUp)){
                return new ResponseEntity<>("User already exists", HttpStatus.BAD_REQUEST);
            }
            RefreshToken refreshToken = refreshTokenService.createRefreshToken(userInfoDto.getUsername());
            String jwtToken = jwtService.generateToken(userInfoDto.getUsername());

            return new ResponseEntity<>(JwtResponseDto.builder().accessToken(jwtToken).refreshToken(refreshToken.getToken()).build(), HttpStatus.OK);
        }
        catch(Exception e){
            return new ResponseEntity<>(e.getMessage(), HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
}
