package org.AuthService.controller;

import org.AuthService.dto.AuthDto;
import org.AuthService.dto.JwtResponseDto;
import org.AuthService.dto.RequestTokenDto;
import org.AuthService.entities.RefreshToken;
import org.AuthService.service.JwtService;
import org.AuthService.service.RefreshTokenService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController

public class TokenController {
    @Autowired
    private AuthenticationManager authenticationManager;
    @Autowired
    private JwtService jwtService;
    @Autowired
    private RefreshTokenService refreshTokenService;


    @PostMapping("/auth/v1/login")
    public ResponseEntity AuthenticateAndGetToken(@RequestBody AuthDto authDto){
        Authentication authentication = authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(authDto.getUserName(), authDto.getPassword()));
        if(authentication.isAuthenticated()){
            RefreshToken refreshToken = refreshTokenService.createRefreshToken(authDto.getUserName());
            return new ResponseEntity<>(JwtResponseDto.builder()
                    .accessToken(jwtService.generateToken(authDto.getUserName()))
                    .refreshToken(refreshToken.getToken())
                    .build(),HttpStatus.OK);
        }else{
            return new ResponseEntity<>("Invalid user request!", HttpStatus.UNAUTHORIZED);
        }
    }

    @PostMapping("/auth/v1/refreshToken")
    public JwtResponseDto refreshToken(@RequestBody RequestTokenDto refreshTokenDto){
        return refreshTokenService.finByToken(refreshTokenDto.getRefreshToken())
                .map(refreshTokenService::verifyExpiration)
                .map(RefreshToken::getUserInfo)
                .map(userInfo -> {
                    String acessToken = jwtService.generateToken(userInfo.getUsername());
                    return JwtResponseDto.builder()
                            .accessToken(acessToken)
                            .refreshToken(refreshTokenDto.getRefreshToken())
                            .build();
                }).orElseThrow(()-> new RuntimeException("Refresh token is not in database!"));
    }
}
