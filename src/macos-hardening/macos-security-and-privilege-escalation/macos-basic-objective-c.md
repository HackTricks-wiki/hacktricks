# macOS Objective-C

{{#include ../../banners/hacktricks-training.md}}

## Objective-C

> [!CAUTION]
> Objective-C로 작성된 프로그램은 [Mach-O 바이너리](macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md)로 컴파일한 뒤에도 런타임 메타데이터를 유지합니다. 여기에는 클래스 이름, 메서드 이름과 타입 인코딩, 인스턴스 변수의 이름과 타입이 포함됩니다. Objective-C의 동적 런타임이 이 정보를 사용합니다. <sup>[[1]](#references)</sup>

이 정보는 [**class-dump**](https://github.com/nygard/class-dump)를 사용하여 가져올 수 있습니다:

```bash
class-dump Kindle.app
```
이러한 이름은 바이너리의 reversing을 더 어렵게 만들기 위해 obfuscate될 수 있습니다.

## Classes, Methods & Objects

### Interface, Properties & Methods

```objectivec
// Declare the interface of the class
@interface MyVehicle : NSObject

// Declare the properties
@property (copy) NSString *vehicleType;
@property int numberOfWheels;

// Declare the methods
- (void)startEngine;
- (void)addWheels:(int)value;

@end
```

### **클래스**

```objectivec
@implementation MyVehicle

// No need to indicate the properties, only define methods

- (void)startEngine {
    NSLog(@"Engine started");
}

- (void)addWheels:(int)value {
    self.numberOfWheels += value;
}

@end
```

### **객체 및 호출 메서드**

인스턴스를 만들 때 **`alloc`** 은 객체의 메모리를 할당하고 0으로 초기화합니다. 이어서 **`init`** 메서드가 객체의 초기 상태를 설정합니다. <sup>[[2]](#references)</sup>

```objectivec
// Something like this:
MyVehicle *newVehicle = [[MyVehicle alloc] init];

// Which is usually expressed as:
MyVehicle *newVehicle = [MyVehicle new];

// To call a method
// [myClassInstance nameOfTheMethodFirstParam:param1 secondParam:param2]
[newVehicle addWheels:4];
```

### **클래스 메서드**

클래스 메서드는 인스턴스 메서드에 쓰는 하이픈(-) 대신 **플러스 기호** (+)로 정의합니다. 예를 들어 **NSString** 클래스의 **`stringWithString`** 메서드가 있습니다.

```objectivec
+ (id)stringWithString:(NSString *)aString;
```

### <span class="translation-source-anchor" id="setter--getter"></span>세터와 게터

점 표기법을 사용하거나 접근자 메서드를 직접 호출해 프로퍼티를 **설정**하고 **읽을** 수 있습니다.

```objectivec
// Set
newVehicle.numberOfWheels = 2;
[newVehicle setNumberOfWheels:3];

// Get
NSLog(@"Number of wheels: %i", newVehicle.numberOfWheels);
NSLog(@"Number of wheels: %i", [newVehicle numberOfWheels]);
```

### **Instance Variables**

클래스 내부 코드에서는 접근자 메서드 대신 프로퍼티에 대해 자동 생성된 인스턴스 변수를 사용할 수 있습니다. 기본 변수 이름은 프로퍼티 이름 앞에 밑줄을 붙인 형태입니다.

```objectivec
- (void)makeLongTruck {
    _numberOfWheels = +10000;
    NSLog(@"Number of wheels: %i", self.numberOfWheels);
}
```

### 프로토콜

프로토콜은 특정 클래스 계층에 종속되지 않는 메서드를 선언합니다. 프로토콜을 채택하는 클래스는 필수 메서드를 구현해야 합니다. <sup>[[2]](#references)</sup>

프로토콜의 메서드는 기본적으로 **필수**입니다. `@required` 는 필수임을 명시하고 `@optional` 은 이후 선언을 선택 사항으로 표시합니다.

```objectivec
@protocol myNewProtocol
- (void) method1; //mandatory
@required
- (void) method2; //mandatory
@optional
- (void) method3; //optional
@end
```

### 모두 함께

```objectivec
// gcc -framework Foundation test_obj.m -o test_obj
#import <Foundation/Foundation.h>

@protocol myVehicleProtocol
- (void) startEngine; //mandatory
@required
- (void) addWheels:(int)value; //mandatory
@optional
- (void) makeLongTruck; //optional
@end

@interface MyVehicle : NSObject <myVehicleProtocol>

@property int numberOfWheels;

- (void)startEngine;
- (void)addWheels:(int)value;
- (void)makeLongTruck;

@end

@implementation MyVehicle : NSObject

- (void)startEngine {
    NSLog(@"Engine started");
}

- (void)addWheels:(int)value {
    self.numberOfWheels += value;
}

- (void)makeLongTruck {
    _numberOfWheels = +10000;
    NSLog(@"Number of wheels: %i", self.numberOfWheels);
}

@end

int main(void) {
    @autoreleasepool {
        MyVehicle *mySuperCar = [MyVehicle new];
        [mySuperCar startEngine];
        mySuperCar.numberOfWheels = 4;
        NSLog(@"Number of wheels: %i", mySuperCar.numberOfWheels);
        [mySuperCar setNumberOfWheels:3];
        NSLog(@"Number of wheels: %i", mySuperCar.numberOfWheels);
        [mySuperCar makeLongTruck];
    }
    return 0;
}
```

### Basic Classes

#### String

```objectivec
// NSString
NSString *bookTitle = @"The Catcher in the Rye";
NSString *bookAuthor = [[NSString alloc] initWithCString:"J.D. Salinger" encoding:NSUTF8StringEncoding];
NSString *bookPublicationYear = [NSString stringWithCString:"1951" encoding:NSUTF8StringEncoding];
```

`NSString` 인스턴스는 **불변**입니다. 내용을 추가하면 새 문자열이 생성됩니다.

```objectivec
NSString *bookDescription = [NSString stringWithFormat:@"%@ by %@ was published in %@", bookTitle, bookAuthor, bookPublicationYear];
```
또는 **mutable** 문자열 클래스를 사용할 수도 있습니다:

```objectivec
NSMutableString *mutableString = [NSMutableString stringWithString:@"The book "];
[mutableString appendString:bookTitle];
[mutableString appendString:@" was written by "];
[mutableString appendString:bookAuthor];
[mutableString appendString:@" and published in "];
[mutableString appendString:bookPublicationYear];
```

#### Number

```objectivec
// character literals.
NSNumber *theLetterZ = @'Z'; // equivalent to [NSNumber numberWithChar:'Z']

// integral literals.
NSNumber *fortyTwo = @42; // equivalent to [NSNumber numberWithInt:42]
NSNumber *fortyTwoUnsigned = @42U; // equivalent to [NSNumber numberWithUnsignedInt:42U]
NSNumber *fortyTwoLong = @42L; // equivalent to [NSNumber numberWithLong:42L]
NSNumber *fortyTwoLongLong = @42LL; // equivalent to [NSNumber numberWithLongLong:42LL]

// floating point literals.
NSNumber *piFloat = @3.141592654F; // equivalent to [NSNumber numberWithFloat:3.141592654F]
NSNumber *piDouble = @3.1415926535; // equivalent to [NSNumber numberWithDouble:3.1415926535]

// BOOL literals.
NSNumber *yesNumber = @YES; // equivalent to [NSNumber numberWithBool:YES]
NSNumber *noNumber = @NO; // equivalent to [NSNumber numberWithBool:NO]
```

#### 배열, 집합 및 딕셔너리

```objectivec
// Immutable arrays
NSArray *colorsArray1 = [NSArray arrayWithObjects:@"red", @"green", @"blue", nil];
NSArray *colorsArray2 = @[@"yellow", @"cyan", @"magenta"];
NSArray *colorsArray3 = @[firstColor, secondColor, thirdColor];

// Mutable arrays
NSMutableArray *mutColorsArray = [NSMutableArray array];
[mutColorsArray addObject:@"red"];
[mutColorsArray addObject:@"green"];
[mutColorsArray addObject:@"blue"];
[mutColorsArray addObject:@"yellow"];
[mutColorsArray replaceObjectAtIndex:0 withObject:@"purple"];

// Immutable sets
NSSet *fruitsSet1 = [NSSet setWithObjects:@"apple", @"banana", @"orange", nil];
NSSet *fruitsSet2 = [NSSet setWithArray:@[@"apple", @"banana", @"orange"]];

// Mutable sets
NSMutableSet *mutFruitsSet = [NSMutableSet setWithObjects:@"apple", @"banana", @"orange", nil];
[mutFruitsSet addObject:@"grape"];
[mutFruitsSet removeObject:@"apple"];


// Dictionary
NSDictionary *fruitColorsDictionary = @{
    @"apple" : @"red",
    @"banana" : @"yellow",
    @"orange" : @"orange",
    @"grape" : @"purple"
};

// In dictionaryWithObjectsAndKeys you specify the value and then the key:
NSDictionary *fruitColorsDictionary2 = [NSDictionary dictionaryWithObjectsAndKeys:
    @"red", @"apple",
    @"yellow", @"banana",
    @"orange", @"orange",
    @"purple", @"grape",
nil];

// Mutable dictionary
NSMutableDictionary *mutFruitColorsDictionary = [NSMutableDictionary dictionaryWithDictionary:fruitColorsDictionary];
[mutFruitColorsDictionary setObject:@"green" forKey:@"apple"];
[mutFruitColorsDictionary removeObjectForKey:@"grape"];
```

### Blocks

블록은 실행할 코드와 캡처한 상태를 하나로 묶는 클로저입니다. 다른 언어의 람다와 비슷하게 인수로 전달하거나 컬렉션에 저장할 수 있습니다. <sup>[[2]](#references)</sup>

```objectivec
returnType (^blockName)(argumentType1, argumentType2, ...) = ^(argumentType1 param1, argumentType2 param2, ...){
    //Perform operations here
};

// For example

int (^suma)(int, int) = ^(int a, int b){
    return a+b;
};
NSLog(@"3+4 = %d", suma(3,4));
```
함수에서 매개변수로 사용할 **block type을 정의하는 것도** 가능합니다:

```objectivec
// Define the block type
typedef void (^callbackLogger)(void);

// Create a block with the block type
callbackLogger myLogger = ^{
    NSLog(@"%@", @"This is my block");
};

// Use it inside a function as a param
void genericLogger(callbackLogger blockParam) {
    NSLog(@"%@", @"This is my function");
    blockParam();
}
genericLogger(myLogger);

// Call it inline
genericLogger(^{
    NSLog(@"%@", @"This is my second block");
});
```

### 파일

```objectivec
// Manager to manage files
NSFileManager *fileManager = [NSFileManager defaultManager];

// Check if file exists:
if ([fileManager fileExistsAtPath:@"/path/to/file.txt" ] == YES) {
    NSLog (@"File exists");
}

// copy files
if ([fileManager copyItemAtPath: @"/path/to/file1.txt" toPath: @"/path/to/file2.txt" error:nil] == YES) {
    NSLog (@"Copy successful");
}

// Check if the content of 2 files match
if ([fileManager contentsEqualAtPath:@"/path/to/file1.txt" andPath:@"/path/to/file2.txt"] == YES) {
    NSLog (@"File contents match");
}

// Delete file
if ([fileManager removeItemAtPath:@"/path/to/file1.txt" error:nil]) {
    NSLog(@"Removed successfully");
}
```

`NSString` 경로 대신 `NSURL` 객체로 파일을 관리할 수도 있습니다. 많은 Foundation API에는 `copyItemAtURL:toURL:error:` 처럼 이름의 `Path` 대신 `URL` 을 사용하는 대응 메서드가 있습니다. Apple은 내부 표현이 더 효율적이므로 파일 시스템의 위치를 지정할 때 URL을 권장합니다. <sup>[[3]](#references)</sup>

```objectivec
NSURL *sourceURL = [NSURL fileURLWithPath:@"/path/to/file1.txt"];
NSURL *destinationURL = [NSURL fileURLWithPath:@"/path/to/file2.txt"];

if ([fileManager copyItemAtURL:sourceURL toURL:destinationURL error:nil]) {
    NSLog(@"Copy successful");
}
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Apple Developer - Objective-C runtime](https://developer.apple.com/documentation/objectivec/objective-c_runtime)
- [2] [Apple - Programming with Objective-C](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/ProgrammingWithObjectiveC/)
- [3] [Apple Developer - FileManager](https://developer.apple.com/documentation/foundation/filemanager)

{{#include ../../banners/hacktricks-training.md}}
