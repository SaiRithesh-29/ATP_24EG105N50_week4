import exp from 'express'
import { userModel } from '../models/userModel.js'
import { verifyToken } from '../middlewares/verifyToken.js'
import {hash,compare} from 'bcryptjs'
import jwt from 'jsonwebtoken'
import {config} from 'dotenv'
const {sign}=jwt
config();
export const commonAPP=exp.Router()


//route for register
commonAPP.post("/users",async(req,res)=>{
    let allowedRoles=["USER","AUTHOR"]
    //get user from req
    const newUser=req.body
    //check role
    if(allowedRoles.includes(newUser)){
        return res.status(404).json({message:"invalid role"})
    }

    //hash password and replace with plain hashed one
    newUser.password=await hash(newUser.password,12)
    //create new user document
    const newUserDoc=new userModel(newUser)
    //save document
    await newUserDoc.save()
    res.status(201).json({message:"user created"})
})


//route for login(USER AUTHOR AND ADMIN)
commonAPP.post("/login",async(req,res)=>{
    const {email,password}=req.body
    //check email exists or not
    const user=await userModel.findOne({email:email})
    if(!user){
        return res.status(400).json({message:"invalid email"})
    }
    //compare password
    const isMatched=await compare(password,user.password)
    //if passwords not matchedd
    if(!isMatched){
        return res.status(400).json({message:"invalid password"})
    }
    //create jwt
    const signedToken=sign({id:user._id,email:email,role:user.role}, process.env.SECRET_KEY,{expiresIn:"2d"})
    //set tokken to cookie header
    res.cookie("token",signedToken,{
        httpOnly:true,
        secure:false,
        sameSite:"lax"
    })
    //remove password forom user document
    const userObj=user.toObject()
    delete userObj.password
    //send res
    res.status(200).json({message:"login success"})
})


//logout
commonAPP.get("/logout",(req,res)=>{
    //delete token from cookie storage
    res.clearCookie("token",{
        httpOnly:true,
        secure:false,
        sameSite:"lax"
    })
    res.status(200).json({messagez:"logout success"})
})


//change password
commonAPP.put("/password",verifyToken("USER","AUTHOR","ADMIN"),async(req,res)=>{
    //check current pass and new pass are same
    const {currentPassword,newPassword}=req.body
    if(currentPassword===newPassword){
        return res.status(200).json({mesage:"both passwords are same"})
    }
    //get cuurent password from user/amdin/author
    const userId=req.user?.id
    const user=await userModel.findById(userId)
    if(!user){
        return res.status(400).json({message:"user not found"})
    }
    //check the current passwrod of req and user are not same
    const compared = await compare(currentPassword,user.password)
    if(!compared){
        return res.status(400).json({message:"current password not same"})
    }
    //hash new password 
    const hashedPassword=await hash(newPassword,10)
    //replace current password of user with hashed new password
    user.password = hashedPassword;
    //save
    await user.save()
    //send res
    res.status(200).json({message:"password changed",payload:user})
})