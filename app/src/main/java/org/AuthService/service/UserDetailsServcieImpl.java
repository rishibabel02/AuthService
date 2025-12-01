package org.AuthService.service;

import lombok.AllArgsConstructor;
import lombok.Data;
import org.AuthService.dto.UserInfoDto;
import org.AuthService.entities.UserInfo;
import org.AuthService.repository.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.HashSet;
import java.util.Objects;
import java.util.UUID;

@Component
@Data
@AllArgsConstructor
public class UserDetailsServcieImpl implements UserDetailsService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        UserInfo user = userRepository.findByUsername(username);
        if(user == null){
            throw new UsernameNotFoundException("User not found with username: " + username);
    }
        return new CustomUserDetails(user);
    }

    public UserInfo checkIfUserAlreadyExists(UserInfoDto userInfoDto){
        return userRepository.findByUsername(userInfoDto.getUsername());
    }

    public Boolean signUp(UserInfoDto userInfoDto){
       userInfoDto.setPassword(passwordEncoder.encode(userInfoDto.getPassword()));
       if(Objects.nonNull(checkIfUserAlreadyExists(userInfoDto))){
           return false;
       }
       String userId = UUID.randomUUID().toString();
        userRepository.save(new UserInfo(
                userId,
                userInfoDto.getUsername(),
                userInfoDto.getPassword(),
                new HashSet<>()
        ));
         return true;
    }

}
