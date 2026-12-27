package namespace.stedd.mifare.classic;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.AuthenticationType;
import namespace.stedd.mifare.type.DdMode;
import namespace.stedd.mifare.type.KeyType;
import namespace.stedd.mifare.type.SamAnswer;

import static namespace.stedd.mifare.MifareCmd.computeAbsoluteBlockNumber;
import static namespace.stedd.mifare.classic.SamMifareClassicCommand.*;
import static namespace.stedd.mifare.type.DdMode.*;

/**
 * Работа SAM-модуля с Mifare Classic.
 * @author Namespace Stedd
 */
public class SamMifareClassicControl extends CmdSystem {

    /**
     * Создание центра работы SAM-модуля с Mifare Classic.
     * @author Namespace Stedd
     * @param reader считыватель Mifare
     */
    public SamMifareClassicControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Выполнение аутентификации карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param authType тип аутентификации:
     *                 1 - First Authenticate,
     *                 иначе - Following Authenticate
     * @param uid уникальный номер карты
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVer версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param keyType тип Mifare-ключа: 0x0a - KeyA, иначе KeyB
     * @param sectorNo номер сектора
     * @param blockNo номер аутентифицируемого блока в карте
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer authenticateSam(byte lc, AuthenticationType.SamMifareClassic authType, byte[] uid,
                                     byte keyNo, byte keyVer, KeyType keyType, int sectorNo, int blockNo) {
        return this.authenticateSam(lc, authType, uid, keyNo, keyVer, keyType, computeAbsoluteBlockNumber(sectorNo, blockNo));
    }

    /**
     * Выполнение аутентификации карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param authType тип аутентификации:
     *                 1 - First Authenticate,
     *                 иначе - Following Authenticate
     * @param uid уникальный номер карты
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVer версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param keyType тип Mifare-ключа: 0x0a - KeyA, иначе KeyB
     * @param sectorNo номер сектора
     * @param blockNo номер аутентифицируемого блока в карте
     * @return успех аутентификации
     */
    public boolean authenticate(byte lc, AuthenticationType.SamMifareClassic authType, byte[] uid,
                                        byte keyNo, byte keyVer, KeyType keyType, int sectorNo, int blockNo) {
        return this.authenticate(lc, authType, uid, keyNo, keyVer, keyType, computeAbsoluteBlockNumber(sectorNo, blockNo));
    }

    /**
     * Выполнение аутентификации карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param authType тип аутентификации:
     *                 1 - First Authenticate,
     *                 иначе - Following Authenticate
     * @param uid уникальный номер карты
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVer версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param keyType тип Mifare-ключа: 0x0a - KeyA, иначе KeyB
     * @param absBlockNo абсолютный номер аутентифицируемого блока в карте
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer authenticateSam(byte lc, AuthenticationType.SamMifareClassic authType, byte[] uid,
                                        byte keyNo, byte keyVer, KeyType keyType, int absBlockNo) {
        return this.getSamData(SAMMifareAuthenticate, ExoCollection.mergeArrays(
                new byte[] { (byte) Math.clamp(lc, 0, 3), authType.getCode() },
                ExoCollection.leadToLength(4, uid),
                new byte[] { (byte) Math.clamp(keyNo, 0, 127), keyVer, keyType.getSamCode(), (byte) absBlockNo }
        ));
    }

    /**
     * Выполнение аутентификации карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param authType тип аутентификации:
     *                 1 - First Authenticate,
     *                 иначе - Following Authenticate
     * @param uid уникальный номер карты
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVer версия Mifare-ключа в SAM-модуле от 0 до 255
     * @param keyType тип Mifare-ключа: 0x0a - KeyA, иначе KeyB
     * @param absBlockNo абсолютный номер аутентифицируемого блока в карте
     * @return успех аутентификации
     */
    public boolean authenticate(byte lc, AuthenticationType.SamMifareClassic authType, byte[] uid,
                                        byte keyNo, byte keyVer, KeyType keyType, int absBlockNo) {
        return this.authenticateSam(lc, authType, uid, keyNo, keyVer, keyType, absBlockNo).isOk();
    }

    /**
     * Чтение блока карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sectorNo номер сектора
     * @param blockNo номер читаемого блока в карте
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer readSam(byte lc, int sectorNo, int blockNo) {
        return this.readSam(lc, computeAbsoluteBlockNumber(sectorNo, blockNo));
    }

    /**
     * Чтение блока карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sectorNo номер сектора
     * @param blockNo номер читаемого блока в карте
     * @return данные прочитанного блока
     */
    public byte[] read(byte lc, int sectorNo, int blockNo) {
        return this.read(lc, computeAbsoluteBlockNumber(sectorNo, blockNo));
    }

    /**
     * Чтение блока карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param absBlockNo абсолютный номер читаемого блока в карте
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer readSam(byte lc, int absBlockNo) {
        return this.getSamData(SAMMifareRead, lc, (byte) absBlockNo);
    }

    /**
     * Чтение блока карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param absBlockNo абсолютный номер читаемого блока в карте
     * @return данные прочитанного блока
     */
    public byte[] read(byte lc, int absBlockNo) {
        return this.readSam(lc, absBlockNo).getData();
    }

    /**
     * Запись блока карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sectorNo номер сектора
     * @param blockNo номер записываемого блока в карте
     * @param data записываемые данные
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer writeSam(byte lc, int sectorNo, int blockNo, byte[] data) {
        return this.writeSam(lc, computeAbsoluteBlockNumber(sectorNo, blockNo), data);
    }

    /**
     * Запись блока карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sectorNo номер сектора
     * @param blockNo номер записываемого блока в карте
     * @param data записываемые данные
     * @return успех записи
     */
    public boolean write(byte lc, int sectorNo, int blockNo, byte[] data) {
        return this.write(lc, computeAbsoluteBlockNumber(sectorNo, blockNo), data);
    }

    /**
     * Запись блока карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param absBlockNo абсолютный номер записываемого блока в карте
     * @param data записываемые данные
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer writeSam(byte lc, int absBlockNo, byte[] data) {
        return this.getSamData(SAMMifareWrite, ExoCollection.mergeArrays(
                new byte[] { lc, (byte) absBlockNo },
                ExoCollection.leadToLength(16, data)
        ));
    }

    /**
     * Запись блока карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param absBlockNo абсолютный номер записываемого блока в карте
     * @param data записываемые данные
     * @return успех записи
     */
    public boolean write(byte lc, int absBlockNo, byte[] data) {
        return this.writeSam(lc, absBlockNo, data).isOk();
    }

    /**
     * Работа с блоком Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param cmd код операции:
     *            <ul>
     *                <li>0xc0 – CLSCRF_SAM_MifareDecrement</li>
     *                <li>0xc1 – CLSCRF_SAM_MifareIncrement</li>
     *                <li>0xc2 – CLSCRF_SAM_MifareRestore</li>
     *            </ul>
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param delta аргумент операции Decrement или Increment
     * @param destinationSectorNumber номер целевого сектора
     * @param destinationBlockNumber номер целевого блока
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer valueSam(byte lc, DdMode cmd, int sourceSectorNumber, int sourceBlockNumber, byte[] delta, int destinationSectorNumber, int destinationBlockNumber) {
        return this.valueSam(lc, cmd, computeAbsoluteBlockNumber(sourceSectorNumber, sourceBlockNumber), delta, computeAbsoluteBlockNumber(destinationSectorNumber, destinationBlockNumber));
    }

    /**
     * Работа с блоком Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param cmd код операции:
     *            <ul>
     *                <li>0xc0 – CLSCRF_SAM_MifareDecrement</li>
     *                <li>0xc1 – CLSCRF_SAM_MifareIncrement</li>
     *                <li>0xc2 – CLSCRF_SAM_MifareRestore</li>
     *            </ul>
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param delta аргумент операции Decrement или Increment
     * @param destinationSectorNumber номер целевого сектора
     * @param destinationBlockNumber номер целевого блока
     * @return успех выполнения работы
     */
    public boolean value(byte lc, DdMode cmd, int sourceSectorNumber, int sourceBlockNumber, byte[] delta, int destinationSectorNumber, int destinationBlockNumber) {
        return this.value(lc, cmd, computeAbsoluteBlockNumber(sourceSectorNumber, sourceBlockNumber), delta, computeAbsoluteBlockNumber(destinationSectorNumber, destinationBlockNumber));
    }

    /**
     * Работа с блоком Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param cmd код операции:
     *            <ul>
     *                <li>0xc0 – CLSCRF_SAM_MifareDecrement</li>
     *                <li>0xc1 – CLSCRF_SAM_MifareIncrement</li>
     *                <li>0xc2 – CLSCRF_SAM_MifareRestore</li>
     *            </ul>
     * @param blkSrc абсолютный номер исходного блока в карте
     * @param delta аргумент операции Decrement или Increment
     * @param blkTgt абсолютный номер блока результата в карте
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer valueSam(byte lc, DdMode cmd, int blkSrc, byte[] delta, int blkTgt) {
        return this.getSamData(SAMMifareValue, ExoCollection.mergeArrays(
                new byte[] { lc, cmd.getCode(), (byte) blkSrc },
                delta,
                new byte[] { (byte) blkTgt }
        ));
    }

    /**
     * Работа с блоком Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param cmd код операции:
     *            <ul>
     *                <li>0xc0 – CLSCRF_SAM_MifareDecrement</li>
     *                <li>0xc1 – CLSCRF_SAM_MifareIncrement</li>
     *                <li>0xc2 – CLSCRF_SAM_MifareRestore</li>
     *            </ul>
     * @param blkSrc абсолютный номер исходного блока в карте
     * @param delta аргумент операции Decrement или Increment
     * @param blkTgt абсолютный номер блока результата в карте
     * @return успех выполнения работы
     */
    public boolean value(byte lc, DdMode cmd, int blkSrc, byte[] delta, int blkTgt) {
        return this.valueSam(lc, cmd, blkSrc, delta, blkTgt).isOk();
    }

    /**
     * Декрементирование блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param delta аргумент операции Decrement
     * @param destinationSectorNumber номер целевого сектора
     * @param destinationBlockNumber номер целевого блока
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer decrementSam(byte lc, int sourceSectorNumber, int sourceBlockNumber, byte[] delta, int destinationSectorNumber, int destinationBlockNumber) {
        return this.decrementSam(lc, computeAbsoluteBlockNumber(sourceSectorNumber, sourceBlockNumber), delta, computeAbsoluteBlockNumber(destinationSectorNumber, destinationBlockNumber));
    }

    /**
     * Декрементирование блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param delta аргумент операции Decrement
     * @param destinationSectorNumber номер целевого сектора
     * @param destinationBlockNumber номер целевого блока
     * @return успех декрементирования
     */
    public boolean decrement(byte lc, int sourceSectorNumber, int sourceBlockNumber, byte[] delta, int destinationSectorNumber, int destinationBlockNumber) {
        return this.decrement(lc, computeAbsoluteBlockNumber(sourceSectorNumber, sourceBlockNumber), delta, computeAbsoluteBlockNumber(destinationSectorNumber, destinationBlockNumber));
    }

    /**
     * Декрементирование блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param blkSrc абсолютный номер исходного блока в карте
     * @param delta аргумент операции Decrement
     * @param blkTgt абсолютный номер блока результата в карте
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer decrementSam(byte lc, int blkSrc, byte[] delta, int blkTgt) {
        return this.getSamData(SAMMifareValue, ExoCollection.mergeArrays(
                new byte[] { lc, Decrement.getCode(), (byte) blkSrc },
                delta,
                new byte[] { (byte) blkTgt }
        ));
    }

    /**
     * Декрементирование блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param blkSrc абсолютный номер исходного блока в карте
     * @param delta аргумент операции Decrement
     * @param blkTgt абсолютный номер блока результата в карте
     * @return успех декрементирования
     */
    public boolean decrement(byte lc, int blkSrc, byte[] delta, int blkTgt) {
        return this.decrementSam(lc, blkSrc, delta, blkTgt).isOk();
    }

    /**
     * Инкрементирование блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param delta аргумент операции Increment
     * @param destinationSectorNumber номер целевого сектора
     * @param destinationBlockNumber номер целевого блока
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer incrementSam(byte lc, int sourceSectorNumber, int sourceBlockNumber, byte[] delta, int destinationSectorNumber, int destinationBlockNumber) {
        return this.incrementSam(lc, computeAbsoluteBlockNumber(sourceSectorNumber, sourceBlockNumber), delta, computeAbsoluteBlockNumber(destinationSectorNumber, destinationBlockNumber));
    }

    /**
     * Инкрементирование блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param delta аргумент операции Increment
     * @param destinationSectorNumber номер целевого сектора
     * @param destinationBlockNumber номер целевого блока
     * @return успех инкрементирования
     */
    public boolean increment(byte lc, int sourceSectorNumber, int sourceBlockNumber, byte[] delta, int destinationSectorNumber, int destinationBlockNumber) {
        return this.increment(lc, computeAbsoluteBlockNumber(sourceSectorNumber, sourceBlockNumber), delta, computeAbsoluteBlockNumber(destinationSectorNumber, destinationBlockNumber));
    }

    /**
     * Инкрементирование блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param blkSrc абсолютный номер исходного блока в карте
     * @param delta аргумент операции Increment
     * @param blkTgt абсолютный номер блока результата в карте
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer incrementSam(byte lc, int blkSrc, byte[] delta, int blkTgt) {
        return this.getSamData(SAMMifareValue, ExoCollection.mergeArrays(
                new byte[] { lc, Increment.getCode(), (byte) blkSrc },
                delta,
                new byte[] { (byte) blkTgt }
        ));
    }

    /**
     * Инкрементирование блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param blkSrc абсолютный номер исходного блока в карте
     * @param delta аргумент операции Increment
     * @param blkTgt абсолютный номер блока результата в карте
     * @return успех инкрементирования
     */
    public boolean increment(byte lc, int blkSrc, byte[] delta, int blkTgt) {
        return this.incrementSam(lc, blkSrc, delta, blkTgt).isOk();
    }

    /**
     * Восстановление блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param destinationSectorNumber номер целевого сектора
     * @param destinationBlockNumber номер целевого блока
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer restoreSam(byte lc, int sourceSectorNumber, int sourceBlockNumber, int destinationSectorNumber, int destinationBlockNumber) {
        return this.restoreSam(lc, computeAbsoluteBlockNumber(sourceSectorNumber, sourceBlockNumber), computeAbsoluteBlockNumber(destinationSectorNumber, destinationBlockNumber));
    }

    /**
     * Восстановление блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param sourceSectorNumber номер исходного сектора
     * @param sourceBlockNumber номер исходного блока
     * @param destinationSectorNumber номер целевого сектора
     * @param destinationBlockNumber номер целевого блока
     * @return успех восстановления
     */
    public boolean restore(byte lc, int sourceSectorNumber, int sourceBlockNumber, int destinationSectorNumber, int destinationBlockNumber) {
        return this.restore(lc, computeAbsoluteBlockNumber(sourceSectorNumber, sourceBlockNumber), computeAbsoluteBlockNumber(destinationSectorNumber, destinationBlockNumber));
    }

    /**
     * Восстановление блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param blkSrc абсолютный номер исходного блока в карте
     * @param blkTgt абсолютный номер блока результата в карте
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer restoreSam(byte lc, int blkSrc, int blkTgt) {
        return this.getSamData(SAMMifareValue, ExoCollection.mergeArrays(
                new byte[] { lc, Restore.getCode(), (byte) blkSrc },
                new byte[4],
                new byte[] { (byte) blkTgt }
        ));
    }

    /**
     * Восстановление блока Value карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param blkSrc абсолютный номер исходного блока в карте
     * @param blkTgt абсолютный номер блока результата в карте
     * @return успех восстановления
     */
    public boolean restore(byte lc, int blkSrc, int blkTgt) {
        return this.restoreSam(lc, blkSrc, blkTgt).isOk();
    }

    /**
     * Смена ключей карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param crypto маска метода компиляции ключей
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVerA версия нового Mifare-ключа KeyA в SAM-модуле от 0 до 255
     * @param keyVerB версия нового Mifare-ключа KeyB в SAM-модуле от 0 до 255
     * @param sectorNo номер сектора
     * @param blockNo номер записываемого блока в карте
     * @param access новые биты доступа в трейлере
     * @param uid уникальный номер карты (не требуется, если Crypto равен 0)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer changeKeySam(byte lc, byte crypto, byte keyNo, byte keyVerA, byte keyVerB, int sectorNo, int blockNo, byte[] access, byte[] uid) {
        return this.changeKeySam(lc, crypto, keyNo, keyVerA, keyVerB, computeAbsoluteBlockNumber(sectorNo, blockNo), access, uid);
    }

    /**
     * Смена ключей карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param crypto маска метода компиляции ключей
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVerA версия нового Mifare-ключа KeyA в SAM-модуле от 0 до 255
     * @param keyVerB версия нового Mifare-ключа KeyB в SAM-модуле от 0 до 255
     * @param sectorNo номер сектора
     * @param blockNo номер записываемого блока в карте
     * @param access новые биты доступа в трейлере
     * @param uid уникальный номер карты (не требуется, если Crypto равен 0)
     * @return успех смены ключей
     */
    public boolean changeKey(byte lc, byte crypto, byte keyNo, byte keyVerA, byte keyVerB, int sectorNo, int blockNo, byte[] access, byte[] uid) {
        return this.changeKey(lc, crypto, keyNo, keyVerA, keyVerB, computeAbsoluteBlockNumber(sectorNo, blockNo), access, uid);
    }

    /**
     * Смена ключей карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param crypto маска метода компиляции ключей
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVerA версия нового Mifare-ключа KeyA в SAM-модуле от 0 до 255
     * @param keyVerB версия нового Mifare-ключа KeyB в SAM-модуле от 0 до 255
     * @param absBlockNo абсолютный номер аутентифицируемого блока в карте
     * @param access новые биты доступа в трейлере
     * @param uid уникальный номер карты (не требуется, если Crypto равен 0)
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer changeKeySam(byte lc, byte crypto, byte keyNo, byte keyVerA, byte keyVerB, int absBlockNo, byte[] access, byte[] uid) {
        return this.getSamData(SAMMifareChangeKey, ExoCollection.mergeArrays(
                new byte[] { lc, crypto, (byte) Math.clamp(keyNo, 0, 127), keyVerA, keyVerB, (byte) absBlockNo },
                ExoCollection.leadToLength(4, access),
                ExoCollection.leadToLength(crypto == (byte) 0x00 ? 0 : 4, uid)
        ));
    }

    /**
     * Смена ключей карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param crypto маска метода компиляции ключей
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVerA версия нового Mifare-ключа KeyA в SAM-модуле от 0 до 255
     * @param keyVerB версия нового Mifare-ключа KeyB в SAM-модуле от 0 до 255
     * @param absBlockNo абсолютный номер аутентифицируемого блока в карте
     * @param access новые биты доступа в трейлере
     * @param uid уникальный номер карты (не требуется, если Crypto равен 0)
     * @return успех смены ключей
     */
    public boolean changeKey(byte lc, byte crypto, byte keyNo, byte keyVerA, byte keyVerB, int absBlockNo, byte[] access, byte[] uid) {
        return this.changeKeySam(lc, crypto, keyNo, keyVerA, keyVerB, absBlockNo, access, uid).isOk();
    }

    /**
     * Смена ключей карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVerA версия нового Mifare-ключа KeyA в SAM-модуле от 0 до 255
     * @param keyVerB версия нового Mifare-ключа KeyB в SAM-модуле от 0 до 255
     * @param sectorNo номер сектора
     * @param blockNo номер записываемого блока в карте
     * @param access новые биты доступа в трейлере
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer changeKeySam(byte lc, byte keyNo, byte keyVerA, byte keyVerB, int sectorNo, int blockNo, byte[] access) {
        return this.changeKeySam(lc, keyNo, keyVerA, keyVerB, computeAbsoluteBlockNumber(sectorNo, blockNo), access);
    }

    /**
     * Смена ключей карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVerA версия нового Mifare-ключа KeyA в SAM-модуле от 0 до 255
     * @param keyVerB версия нового Mifare-ключа KeyB в SAM-модуле от 0 до 255
     * @param sectorNo номер сектора
     * @param blockNo номер записываемого блока в карте
     * @param access новые биты доступа в трейлере
     * @return успех смены ключей
     */
    public boolean changeKey(byte lc, byte keyNo, byte keyVerA, byte keyVerB, int sectorNo, int blockNo, byte[] access) {
        return this.changeKey(lc, keyNo, keyVerA, keyVerB, computeAbsoluteBlockNumber(sectorNo, blockNo), access);
    }

    /**
     * Смена ключей карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVerA версия нового Mifare-ключа KeyA в SAM-модуле от 0 до 255
     * @param keyVerB версия нового Mifare-ключа KeyB в SAM-модуле от 0 до 255
     * @param absBlockNo абсолютный номер аутентифицируемого блока в карте
     * @param access новые биты доступа в трейлере
     * @return ответ при работе с SAM-модулем
     */
    public SamAnswer changeKeySam(byte lc, byte keyNo, byte keyVerA, byte keyVerB, int absBlockNo, byte[] access) {
        return this.changeKeySam(lc, (byte) 0x00, keyNo, keyVerA, keyVerB, absBlockNo, access, new byte[0]);
    }

    /**
     * Смена ключей карты Mifare Classic.
     * @author Namespace Stedd
     * @param lc логический канал от 0 до 3
     * @param keyNo номер Mifare-ключа в SAM-модуле от 1 до 127
     * @param keyVerA версия нового Mifare-ключа KeyA в SAM-модуле от 0 до 255
     * @param keyVerB версия нового Mifare-ключа KeyB в SAM-модуле от 0 до 255
     * @param absBlockNo абсолютный номер аутентифицируемого блока в карте
     * @param access новые биты доступа в трейлере
     * @return успех смены ключей
     */
    public boolean changeKey(byte lc, byte keyNo, byte keyVerA, byte keyVerB, int absBlockNo, byte[] access) {
        return this.changeKeySam(lc, keyNo, keyVerA, keyVerB, absBlockNo, access).isOk();
    }

}
